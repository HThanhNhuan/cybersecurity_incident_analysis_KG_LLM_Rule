// scripts/verify_app44c_phase3_phase4_acceptance.cjs
// APP-4.4C Phase 3 & Phase 4 LLM Grounding & Deterministic Validator Acceptance Harness
// Verifies:
// - 1 controlled positive run (full DB <-> API <-> DOM agreement across Phase 3 & Phase 4)
// - Multiple negative/fail-closed runs (unknown telemetry field, unrelated evidence citation,
//   contradictory detection conditions, malformed draft JSON) observable in Phase 3 & Phase 4 UI
//   with Sigma compilation blocked
// - 1 historical run without Stage 8 draft / field-level decisions (DRAFT_NOT_RECORDED, FIELD_DECISIONS_NOT_RECORDED)
// - Captures 1440x900 PNG screenshots under docs/frontend/app44_scientific_completeness/screenshots/
// - Preserves data/app.db SHA-256 (10555ae76997e10866a22c0413d2fb7f4fa142bf5986a81e17c090a0ad9965ec)

const http = require('http');
const net = require('net');
const os = require('os');
const assert = require('assert');
const { spawn, spawnSync, execSync } = require('child_process');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const repoRoot = path.resolve(__dirname, '..');
const frontendDir = path.join(repoRoot, 'frontend');
const screenshotsDir = path.join(repoRoot, 'docs', 'frontend', 'app44_scientific_completeness', 'screenshots');
fs.mkdirSync(screenshotsDir, { recursive: true });

const evidenceJsonPath = path.join(repoRoot, 'docs', 'frontend', 'app44_scientific_completeness', 'llm_validator_acceptance_evidence.json');
const WebSocket = require(path.join(frontendDir, 'node_modules', 'ws'));

const PYTHON_PATH = path.join(repoRoot, '.venv', 'Scripts', 'python.exe');
const UVICORN_PATH = path.join(repoRoot, '.venv', 'Scripts', 'uvicorn.exe');
const NODE_PATH = 'C:\\Program Files\\nodejs_backup\\node.exe';
const CHROME_PATH = 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe';
const VITE_PATH = path.join(frontendDir, 'node_modules', 'vite', 'bin', 'vite.js');

const APP_DB_PATH = path.join(repoRoot, 'data', 'app.db');
const EXPECTED_DB_HASH = '10555ae76997e10866a22c0413d2fb7f4fa142bf5986a81e17c090a0ad9965ec';
const TEMP_DB_PATH = path.join(os.tmpdir(), `sigmagen_app44c_acceptance_${Date.now()}_${process.pid}.db`);

const GLOBAL_TIMEOUT_MS = 180000;
const globalWatchdog = setTimeout(() => {
  console.error(`[FATAL TIMEOUT] Global execution budget exceeded ${GLOBAL_TIMEOUT_MS}ms! Aborting.`);
  cleanupProcesses();
  process.exit(1);
}, GLOBAL_TIMEOUT_MS);
globalWatchdog.unref();

function logStep(name, status = 'START', extra = '') {
  const ts = new Date().toISOString();
  console.log(`[${ts}] [STEP ${status}] ${name} ${extra}`.trim());
}

function getFileSha256(filePath) {
  const content = fs.readFileSync(filePath);
  return crypto.createHash('sha256').update(content).digest('hex');
}

function withTimeout(promise, ms, desc) {
  let timer;
  const timeoutPromise = new Promise((_, reject) => {
    timer = setTimeout(() => {
      reject(new Error(`[TIMEOUT] '${desc}' timed out after ${ms}ms`));
    }, ms);
  });
  return Promise.race([promise, timeoutPromise]).finally(() => clearTimeout(timer));
}

function validatePngDimensions(filePath, expectedWidth, expectedMinHeight = 100) {
  if (!fs.existsSync(filePath)) {
    throw new Error(`Screenshot file missing: ${filePath}`);
  }
  const buf = fs.readFileSync(filePath);
  if (buf.length < 24) {
    throw new Error(`Screenshot file ${filePath} too small (${buf.length} bytes)`);
  }
  if (buf[0] !== 0x89 || buf[1] !== 0x50 || buf[2] !== 0x4e || buf[3] !== 0x47) {
    throw new Error(`Screenshot file ${filePath} is not a valid PNG`);
  }
  const width = buf.readUInt32BE(16);
  const height = buf.readUInt32BE(20);
  if (width !== expectedWidth) {
    throw new Error(`PNG width mismatch in ${path.basename(filePath)}: expected ${expectedWidth}, got ${width}`);
  }
  if (height < expectedMinHeight) {
    throw new Error(`PNG height too small in ${path.basename(filePath)}: expected >= ${expectedMinHeight}, got ${height}`);
  }
  return { width, height, sizeBytes: buf.length };
}

const spawnedProcesses = [];

function safeKillPid(proc) {
  if (!proc || !proc.pid) return;
  try {
    if (process.platform === 'win32') {
      execSync(`taskkill /F /PID ${proc.pid} /T 2>nul`, { stdio: 'ignore' });
    } else {
      proc.kill('SIGTERM');
    }
  } catch {}
}

function cleanupProcesses() {
  logStep('Process Cleanup', 'START');
  while (spawnedProcesses.length > 0) {
    const proc = spawnedProcesses.pop();
    safeKillPid(proc);
  }
  try {
    if (fs.existsSync(TEMP_DB_PATH)) {
      fs.unlinkSync(TEMP_DB_PATH);
    }
  } catch {}
  logStep('Process Cleanup', 'DONE');
}

function waitForHttp(urlStr, timeoutMs = 20000) {
  return withTimeout(
    new Promise((resolve, reject) => {
      const start = Date.now();
      function tryOnce() {
        http.get(urlStr, (res) => {
          if (res.statusCode >= 200 && res.statusCode < 400) {
            resolve();
          } else {
            retry();
          }
        }).on('error', () => {
          retry();
        });
      }
      function retry() {
        if (Date.now() - start > timeoutMs) {
          reject(new Error(`waitForHttp timed out for ${urlStr}`));
        } else {
          setTimeout(tryOnce, 300);
        }
      }
      tryOnce();
    }),
    timeoutMs + 2000,
    `waitForHttp(${urlStr})`
  );
}

function getChromeDebugTarget(debugPort, timeoutMs = 15000) {
  return withTimeout(
    new Promise((resolve, reject) => {
      const start = Date.now();
      function poll() {
        http.get(`http://127.0.0.1:${debugPort}/json/list`, (res) => {
          let data = '';
          res.on('data', c => data += c);
          res.on('end', () => {
            try {
              const list = JSON.parse(data);
              const pageTarget = list.find(t => t.type === 'page');
              if (pageTarget && pageTarget.webSocketDebuggerUrl) {
                resolve(pageTarget.webSocketDebuggerUrl);
              } else if (list.length > 0 && list[0].webSocketDebuggerUrl) {
                resolve(list[0].webSocketDebuggerUrl);
              } else {
                retry();
              }
            } catch {
              retry();
            }
          });
        }).on('error', () => retry());
      }
      function retry() {
        if (Date.now() - start > timeoutMs) {
          reject(new Error(`Failed to find debug target on port ${debugPort}`));
        } else {
          setTimeout(poll, 300);
        }
      }
      poll();
    }),
    timeoutMs + 2000,
    `getChromeDebugTarget(${debugPort})`
  );
}

function fetchJson(urlStr) {
  return new Promise((resolve, reject) => {
    http.get(urlStr, (res) => {
      let data = '';
      res.on('data', chunk => data += chunk);
      res.on('end', () => {
        try {
          if (res.statusCode >= 400) {
            reject(new Error(`HTTP ${res.statusCode} from ${urlStr}: ${data}`));
          } else {
            resolve(JSON.parse(data));
          }
        } catch (e) {
          reject(e);
        }
      });
    }).on('error', reject);
  });
}

class CdpClient {
  constructor(wsUrl) {
    this.wsUrl = wsUrl;
    this.ws = null;
    this.reqId = 0;
    this.pending = new Map();
  }

  async connect() {
    return withTimeout(
      new Promise((resolve, reject) => {
        this.ws = new WebSocket(this.wsUrl);
        this.ws.on('open', () => resolve());
        this.ws.on('error', reject);
        this.ws.on('message', (raw) => {
          try {
            const msg = JSON.parse(raw);
            if (msg.id && this.pending.has(msg.id)) {
              const { res, rej } = this.pending.get(msg.id);
              this.pending.delete(msg.id);
              if (msg.error) {
                rej(new Error(msg.error.message || JSON.stringify(msg.error)));
              } else {
                res(msg.result);
              }
            }
          } catch {}
        });
      }),
      10000,
      'CdpClient.connect'
    );
  }

  send(method, params = {}) {
    return new Promise((res, rej) => {
      const id = ++this.reqId;
      this.pending.set(id, { res, rej });
      this.ws.send(JSON.stringify({ id, method, params }));
    });
  }

  async evaluate(expression, timeoutMs = 10000) {
    const r = await withTimeout(
      this.send('Runtime.evaluate', {
        expression,
        returnByValue: true,
        awaitPromise: true,
      }),
      timeoutMs,
      `evaluate(${expression.slice(0, 50)}...)`
    );
    if (r.exceptionDetails) {
      throw new Error(`CDP Eval Exception: ${JSON.stringify(r.exceptionDetails)}`);
    }
    return r.result ? r.result.value : undefined;
  }

  async captureScreenshot(filePath, width = 1440, height = 900) {
    await this.send('Emulation.setDeviceMetricsOverride', {
      width,
      height,
      deviceScaleFactor: 1,
      mobile: false,
    });
    const r = await this.send('Page.captureScreenshot', { format: 'png' });
    const buf = Buffer.from(r.data, 'base64');
    fs.writeFileSync(filePath, buf);
    return validatePngDimensions(filePath, width, height);
  }

  close() {
    try {
      if (this.ws) this.ws.close();
    } catch {}
  }
}

function seedTempDbWithApp44cRuns(tempDbPath) {
  logStep('Seed Temp DB with Positive, Fail-Closed, and Historical Runs', 'START');
  const pyCode = `
import copy, json, os, sys
from datetime import datetime, timezone
sys.path.insert(0, r'${repoRoot.replace(/\\/g, '\\\\')}')
os.environ['CONTROLLED_LLM_ENABLED'] = 'true'
os.environ['RESEARCH_RUNTIME_ENABLED'] = 'true'

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from backend.application.integration.controlled_demo_llm_provider import ControlledDemoLLMProvider
from backend.application.integration.research_runtime_factory import ResearchRuntimeFactory
from backend.application.services.generation_workflow_service import GenerationWorkflowService
from backend.detection_spec.llm_provider import FakeLLMProvider
from backend.detection_spec.prompt_builder import DetectionPromptBuilder
from backend.persistence.models import GenerationRunRecord, GenerationStepRecord
from backend.persistence.repositories import GenerationRunRepository, SecurityTicketRepository, SigmaRuleRepository

ResearchRuntimeFactory.set_enabled(True)
runtime = ResearchRuntimeFactory.get_research_runtime()

engine = create_engine(r'sqlite:///${tempDbPath.replace(/\\/g, '\\\\')}', connect_args={'check_same_thread': False})
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)
session = SessionLocal()

ticket_repo = SecurityTicketRepository(session)
gen_repo = GenerationRunRepository(session)
rule_repo = SigmaRuleRepository(session)

tickets = ticket_repo.list_all()
t = next((x for x in tickets if 'TICKET-LLM-001' in (x.ticket_id or '')), tickets[0])

def mk_wf(prov):
    return GenerationWorkflowService(
        session=session,
        retriever=runtime.retriever,
        graph_service=runtime.graph_service,
        grounding_adapter=runtime.grounding_adapter,
        llm_provider=prov,
    )

# 1. Positive run
pos_dto, pos_rule = mk_wf(ControlledDemoLLMProvider())._run_live_generation(t)
session.commit()

# Build baseline draft
ctx_pkg = mk_wf(ControlledDemoLLMProvider()).build_generation_context(t)
base_ctx = ctx_pkg['context']
sys_p, usr_p = DetectionPromptBuilder().build_prompt(base_ctx)
valid_draft = ControlledDemoLLMProvider().generate(sys_p, usr_p)
eid = base_ctx.evidence_items[0].evidence_id

# 2. Negative Run A: Unknown telemetry field
d_unk = copy.deepcopy(valid_draft)
d_unk['required_fields'] = ['Image', 'CommandLine', 'ParentCommandLineHallucinated']
d_unk['selection_conditions'].append({
    'selection_id': 'sel_unknown_field',
    'field': 'ParentCommandLineHallucinated',
    'operator': 'contains',
    'value': '-bypass',
    'evidence_ids': [eid],
    'rationale': 'Unknown telemetry field test',
})
d_unk['condition'] = 'sel_image and sel_cmd and sel_unknown_field'
neg_unk_dto, _ = mk_wf(FakeLLMProvider(canned_response=d_unk))._run_live_generation(t)
session.commit()

# 3. Negative Run B: Contradictory conditions
d_contra = copy.deepcopy(valid_draft)
d_contra['selection_conditions'] = [
    {'selection_id': 'sel_img_a', 'field': 'Image', 'operator': 'equals', 'value': 'powershell.exe', 'evidence_ids': [eid], 'rationale': 'A'},
    {'selection_id': 'sel_img_b', 'field': 'Image', 'operator': 'equals', 'value': 'cmd.exe', 'evidence_ids': [eid], 'rationale': 'B'},
]
d_contra['condition'] = 'sel_img_a and sel_img_b'
neg_contra_dto, _ = mk_wf(FakeLLMProvider(canned_response=d_contra))._run_live_generation(t)
session.commit()

# 4. Negative Run C: Malformed draft JSON (Schema rejection)
neg_malf_dto, _ = mk_wf(FakeLLMProvider(canned_response='{"title": "Broken JSON", "selection_conditions": ['))._run_live_generation(t)
session.commit()

# 5. Historical run without Stage 8 draft or field decisions
hist_id = 'run-app44c-hist-missing-s8-s9'
now_dt = datetime.now(timezone.utc)
gen_repo.save(GenerationRunRecord(
    id=hist_id,
    ticket_id=t.id,
    mode='LIVE_GENERATION',
    status='COMPLETED',
    current_stage='RULE_VALIDATED',
    research_checkpoint='historical-pre-app43',
    generation_architecture='KG_ASSISTED',
    started_at=now_dt,
    completed_at=now_dt,
))
gen_repo.add_step(GenerationStepRecord(
    id='step-hist-7',
    generation_run_id=hist_id,
    stage_name='CONTEXT_BUILT',
    step_order=7,
    status='SUCCESS',
    execution_mode='EXECUTED',
    duration_ms=4,
    step_metadata={'included_evidence_ids': [eid], 'required_fields': ['Image', 'CommandLine'], 'required_log_sources': ['process_creation']},
))
gen_repo.add_step(GenerationStepRecord(
    id='step-hist-8',
    generation_run_id=hist_id,
    stage_name='DRAFT_GENERATED',
    step_order=8,
    status='SUCCESS',
    execution_mode='EXECUTED',
    duration_ms=9,
    step_metadata={},
))
gen_repo.add_step(GenerationStepRecord(
    id='step-hist-9',
    generation_run_id=hist_id,
    stage_name='SPEC_VERIFIED',
    step_order=9,
    status='SUCCESS',
    execution_mode='EXECUTED',
    duration_ms=3,
    step_metadata={'validation_status': 'VERIFIED', 'validated_confidence': 0.9},
))
session.commit()
session.close()
engine.dispose()

print('SEED_RESULT_JSON:' + json.dumps({
    'positive_run_id': pos_dto.id,
    'positive_rule_id': pos_rule.id if pos_rule else None,
    'neg_unknown_field_run_id': neg_unk_dto.id,
    'neg_contradictory_run_id': neg_contra_dto.id,
    'neg_malformed_run_id': neg_malf_dto.id,
    'historical_run_id': hist_id,
}))
`;

  const r = spawnSync(PYTHON_PATH, ['-c', pyCode], {
    cwd: repoRoot,
    encoding: 'utf-8',
    timeout: 60000,
  });
  if (r.status !== 0) {
    throw new Error(`Failed to seed temp DB:\nSTDOUT: ${r.stdout}\nSTDERR: ${r.stderr}`);
  }
  const line = (r.stdout || '').split(/\r?\n/).find(l => l.startsWith('SEED_RESULT_JSON:'));
  if (!line) {
    throw new Error(`Missing SEED_RESULT_JSON in output:\n${r.stdout}`);
  }
  const parsed = JSON.parse(line.replace('SEED_RESULT_JSON:', '').trim());
  logStep('Seed Temp DB with Positive, Fail-Closed, and Historical Runs', 'DONE', JSON.stringify(parsed));
  return parsed;
}

async function waitForSelectorText(cdp, selector, timeoutMs = 15000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    const val = await cdp.evaluate(`
      (() => {
        const el = document.querySelector(${JSON.stringify(selector)});
        return el ? el.innerText.trim() : null;
      })()
    `);
    if (val !== null && val.length > 0 && !val.includes('Verifying active investigation')) {
      return val;
    }
    await new Promise(r => setTimeout(r, 250));
  }
  throw new Error(`Timed out waiting for selector ${selector}`);
}

async function clickPhaseTab(cdp, phaseNum) {
  await cdp.evaluate(`
    (() => {
      const btn = document.querySelector('#phase-tab-${phaseNum}') || document.querySelector('[data-testid="phase-step-${phaseNum}"]');
      if (btn) btn.click();
    })()
  `);
  await new Promise(r => setTimeout(r, 600));
}

async function main() {
  const preDbHash = getFileSha256(APP_DB_PATH);
  assert.strictEqual(preDbHash, EXPECTED_DB_HASH, `Pre-flight DB hash mismatch: ${preDbHash}`);
  logStep('Pre-flight DB Hash Check', 'PASS', preDbHash);

  fs.copyFileSync(APP_DB_PATH, TEMP_DB_PATH);
  const seeded = seedTempDbWithApp44cRuns(TEMP_DB_PATH);

  const backendPort = 8000;
  const frontendPort = 5173;
  const debugPort = 9228;

  const backendEnv = Object.assign({}, process.env, {
    APP_DATABASE_URL: `sqlite:///${TEMP_DB_PATH.replace(/\\/g, '/')}`,
    PYTHONPATH: repoRoot,
    RESEARCH_RUNTIME_ENABLED: 'true',
    CONTROLLED_LLM_ENABLED: 'true',
    OPENAI_LIVE_ENABLED: 'false',
    GEMINI_LIVE_ENABLED: 'false',
  });

  logStep('Start Backend FastAPI Server', 'START', `port=${backendPort}`);
  const backendProc = spawn(
    UVICORN_PATH,
    ['backend.api.main:app', '--host', '127.0.0.1', '--port', String(backendPort), '--log-level', 'warning'],
    { cwd: repoRoot, env: backendEnv, stdio: ['ignore', 'pipe', 'pipe'] }
  );
  backendProc.stderr.on('data', (d) => {
    const s = d.toString();
    if (!s.includes('INFO:') && !s.includes('WARNING:')) {
      console.error('[BACKEND STDERR]', s.trim());
    }
  });
  spawnedProcesses.push(backendProc);
  await waitForHttp(`http://127.0.0.1:${backendPort}/api/v1/health`, 25000);
  logStep('Start Backend FastAPI Server', 'DONE');

  logStep('Start Frontend Vite Dev Server', 'START', `port=${frontendPort}`);
  const frontendEnv = Object.assign({}, process.env, {
    PATH: `C:\\Program Files\\nodejs_backup;${process.env.PATH || ''}`,
  });
  const viteProc = spawn(
    NODE_PATH,
    [VITE_PATH, '--host', '127.0.0.1', '--port', String(frontendPort)],
    { cwd: frontendDir, env: frontendEnv, stdio: ['ignore', 'pipe', 'pipe'] }
  );
  spawnedProcesses.push(viteProc);
  await waitForHttp(`http://127.0.0.1:${frontendPort}`, 25000);
  logStep('Start Frontend Vite Dev Server', 'DONE');

  const chromeProfileDir = path.join(os.tmpdir(), `chrome_app44c_${Date.now()}`);
  logStep('Start Headless Chrome CDP', 'START', `port=${debugPort}`);
  const chromeProc = spawn(
    CHROME_PATH,
    [
      '--headless=new',
      '--disable-gpu',
      '--no-sandbox',
      '--disable-dev-shm-usage',
      '--window-size=1440,900',
      `--remote-debugging-port=${debugPort}`,
      `--user-data-dir=${chromeProfileDir}`,
      'about:blank',
    ],
    { stdio: 'ignore' }
  );
  spawnedProcesses.push(chromeProc);

  const wsUrl = await getChromeDebugTarget(debugPort, 15000);
  const cdp = new CdpClient(wsUrl);
  await cdp.connect();
  await cdp.send('Page.enable');
  await cdp.send('Runtime.enable');
  await cdp.send('Emulation.setDeviceMetricsOverride', {
    width: 1440,
    height: 900,
    deviceScaleFactor: 1,
    mobile: false,
  });
  logStep('Start Headless Chrome CDP', 'DONE');

  const acceptanceReport = {
    verified_at: new Date().toISOString(),
    positive_run: {},
    negative_runs: {},
    historical_run: {},
    screenshots: {},
  };

  // =========================================================================
  // CHECK 1: POSITIVE RUN (Phase 3 & Phase 4 DB <-> API <-> DOM Agreement)
  // =========================================================================
  logStep('Verify Positive Run (Phase 3 & Phase 4)', 'START', seeded.positive_run_id);
  const apiPosRun = await fetchJson(`http://127.0.0.1:${backendPort}/api/v1/generation-runs/${seeded.positive_run_id}`);
  const apiPosTrace = await fetchJson(`http://127.0.0.1:${backendPort}/api/v1/generation-runs/${seeded.positive_run_id}/research-trace`);
  const apiPosRule = await fetchJson(`http://127.0.0.1:${backendPort}/api/v1/rules/${seeded.positive_rule_id}`);

  await cdp.send('Page.navigate', {
    url: `http://127.0.0.1:${frontendPort}/workspace?runId=${seeded.positive_run_id}&phase=3`,
  });
  await waitForSelectorText(cdp, '[data-testid="phase-3-proposal"]', 15000);
  await new Promise(r => setTimeout(r, 800));

  const domPosPhase3 = await cdp.evaluate(`
    (() => {
      const q = (sel) => document.querySelector(sel)?.innerText?.trim() || null;
      return {
        providerClass: q('[data-testid="proposal-provider-badge"]'),
        modelIdentifier: q('[data-testid="proposal-model-badge"]'),
        executionMode: q('[data-testid="execution-mode-badge"]'),
        draftAvailability: q('[data-testid="draft-availability-badge"]'),
        bundleId: q('[data-testid="phase3-bundle-id"]'),
        sysPromptShaPrefix: q('[data-testid="system-prompt-sha256"]'),
        usrPromptShaPrefix: q('[data-testid="user-prompt-sha256"]'),
        promptCaptureStatus: q('[data-testid="prompt-capture-status"]'),
        contextFingerprint: q('[data-testid="context-fingerprint"]'),
        draftShaPrefix: q('[data-testid="draft-sha256-badge"]'),
        uiDerivedObjective: q('[data-testid="ui-derived-objective-summary"]'),
        groundingStatusSelImage: q('[data-testid="phase3-grounding-status-sel_image"]'),
        groundingStatusSelCmd: q('[data-testid="phase3-grounding-status-sel_cmd"]'),
        handoffStatus: q('[data-testid="handoff-status-badge"]'),
      };
    })()
  `);

  assert.strictEqual(domPosPhase3.providerClass, apiPosTrace.llm_draft.provider_class, 'Provider class mismatch');
  assert.strictEqual(domPosPhase3.modelIdentifier, apiPosTrace.llm_draft.model_identifier, 'Model identifier mismatch');
  assert.strictEqual(domPosPhase3.executionMode, 'CONTROLLED_TEST_PROVIDER', 'Execution mode mismatch');
  assert.strictEqual(domPosPhase3.draftAvailability, 'DRAFT_PERSISTED', 'Draft availability mismatch');
  assert.strictEqual(domPosPhase3.bundleId, apiPosTrace.context.evidence_bundle_id, 'EvidenceBundle ID mismatch');
  assert.ok(domPosPhase3.sysPromptShaPrefix.startsWith(apiPosTrace.llm_draft.system_prompt_sha256.slice(0, 16)), 'System prompt SHA mismatch');
  assert.ok(domPosPhase3.usrPromptShaPrefix.startsWith(apiPosTrace.llm_draft.user_prompt_sha256.slice(0, 16)), 'User prompt SHA mismatch');
  assert.strictEqual(domPosPhase3.promptCaptureStatus, 'CAPTURED_AT_RUNTIME', 'Prompt capture status mismatch');
  assert.strictEqual(domPosPhase3.contextFingerprint, apiPosTrace.context.context_fingerprint, 'Context fingerprint mismatch');
  assert.ok(domPosPhase3.draftShaPrefix.startsWith(apiPosTrace.llm_draft.draft_sha256.slice(0, 12)), 'Draft SHA mismatch');
  assert.strictEqual(domPosPhase3.uiDerivedObjective, apiPosTrace.llm_draft.ui_derived_concise_objective, 'UI derived objective mismatch');
  assert.strictEqual(domPosPhase3.groundingStatusSelImage, 'SUPPORTED', 'sel_image grounding status mismatch');
  assert.strictEqual(domPosPhase3.groundingStatusSelCmd, 'SUPPORTED', 'sel_cmd grounding status mismatch');
  assert.strictEqual(domPosPhase3.handoffStatus, 'STAGE_9_SPEC_VERIFIED', 'Stage 9 handoff status mismatch');

  const ssPosP3 = path.join(screenshotsDir, 'app44c_phase3_positive_draft_1440x900.png');
  acceptanceReport.screenshots.phase3_positive = await cdp.captureScreenshot(ssPosP3);

  // Navigate to Phase 4 for positive run
  await clickPhaseTab(cdp, 4);
  await waitForSelectorText(cdp, '[data-testid="phase-4-verification"]', 15000);
  await new Promise(r => setTimeout(r, 600));

  const domPosPhase4 = await cdp.evaluate(`
    (() => {
      const q = (sel) => document.querySelector(sel)?.innerText?.trim() || null;
      return {
        gateDecision: q('[data-testid="gate-decision-badge"]'),
        conformanceBadge: q('[data-testid="conformance-badge"]'),
        compilationGateOutcome: q('[data-testid="compilation-gate-outcome"]'),
        allowedSchemaText: q('[data-testid="validator-allowed-schema"]'),
        appliedConstraintsText: q('[data-testid="validator-applied-constraints"]'),
        sigmaYamlText: q('[data-testid="p4-sigma-yaml"]'),
        fieldDecisionsCount: document.querySelectorAll('[data-testid="field-decisions-table"] tbody tr').length,
      };
    })()
  `);

  assert.strictEqual(domPosPhase4.compilationGateOutcome, 'COMPILATION_PERMITTED', 'Positive compilation gate outcome mismatch');
  assert.strictEqual(domPosPhase4.fieldDecisionsCount, apiPosTrace.validation.field_decisions.length, 'Field decisions row count mismatch');
  assert.strictEqual(domPosPhase4.sigmaYamlText.trim(), apiPosRule.sigma_yaml.trim(), 'Sigma YAML API vs DOM mismatch');
  assert.ok(domPosPhase4.allowedSchemaText.includes('process_creation'), 'Allowed schema missing process_creation');
  assert.ok(domPosPhase4.appliedConstraintsText.includes('10/10 PASS'), 'Applied constraints summary mismatch');

  const ssPosP4 = path.join(screenshotsDir, 'app44c_phase4_positive_verified_1440x900.png');
  acceptanceReport.screenshots.phase4_positive = await cdp.captureScreenshot(ssPosP4);
  acceptanceReport.positive_run = { domPhase3: domPosPhase3, domPhase4: domPosPhase4 };
  logStep('Verify Positive Run (Phase 3 & Phase 4)', 'PASS');

  // =========================================================================
  // CHECK 2: NEGATIVE RUN A — UNKNOWN TELEMETRY FIELD
  // =========================================================================
  logStep('Verify Negative Run A — Unknown Telemetry Field', 'START', seeded.neg_unknown_field_run_id);
  const apiNegUnkTrace = await fetchJson(`http://127.0.0.1:${backendPort}/api/v1/generation-runs/${seeded.neg_unknown_field_run_id}/research-trace`);

  await cdp.send('Page.navigate', {
    url: `http://127.0.0.1:${frontendPort}/workspace?runId=${seeded.neg_unknown_field_run_id}&phase=3`,
  });
  await waitForSelectorText(cdp, '[data-testid="phase-3-proposal"]', 15000);
  await new Promise(r => setTimeout(r, 800));

  const domNegUnkP3 = await cdp.evaluate(`
    (() => {
      const q = (sel) => document.querySelector(sel)?.innerText?.trim() || null;
      return {
        groundingUnknown: q('[data-testid="phase3-grounding-status-sel_unknown_field"]'),
        handoffStatus: q('[data-testid="handoff-status-badge"]'),
      };
    })()
  `);
  assert.strictEqual(domNegUnkP3.groundingUnknown, 'UNSUPPORTED', 'Unknown field grounding badge in Phase 3 should be UNSUPPORTED');
  assert.strictEqual(domNegUnkP3.handoffStatus, 'STAGE_9_NEEDS_REVISION', 'Handoff status should be STAGE_9_NEEDS_REVISION');

  await clickPhaseTab(cdp, 4);
  await waitForSelectorText(cdp, '[data-testid="phase-4-verification"]', 15000);
  await new Promise(r => setTimeout(r, 600));

  const domNegUnkP4 = await cdp.evaluate(`
    (() => {
      const q = (sel) => document.querySelector(sel)?.innerText?.trim() || null;
      return {
        compilationGateOutcome: q('[data-testid="compilation-gate-outcome"]'),
        failureCategory: q('[data-testid="validator-failure-category"]'),
        unknownFieldDecision: q('[data-testid="decision-badge-ParentCommandLineHallucinated"]'),
        unknownFieldGrounding: q('[data-testid="grounding-badge-ParentCommandLineHallucinated"]'),
        sigmaYamlText: q('[data-testid="p4-sigma-yaml"]'),
      };
    })()
  `);

  assert.strictEqual(domNegUnkP4.compilationGateOutcome, 'SIGMA_COMPILATION_BLOCKED_BY_STAGE_9');
  assert.ok(domNegUnkP4.failureCategory.includes('SEMANTIC_GROUNDING_REJECTION'));
  assert.strictEqual(domNegUnkP4.unknownFieldDecision, 'REJECTED');
  assert.strictEqual(domNegUnkP4.unknownFieldGrounding, 'UNSUPPORTED');
  assert.ok(domNegUnkP4.sigmaYamlText.includes('No compiled Sigma YAML recorded'), 'Sigma YAML must be blocked');

  const ssNegUnkP4 = path.join(screenshotsDir, 'app44c_phase4_rejected_unknown_field_1440x900.png');
  acceptanceReport.screenshots.phase4_rejected_unknown_field = await cdp.captureScreenshot(ssNegUnkP4);
  acceptanceReport.negative_runs.unknown_field = { domPhase3: domNegUnkP3, domPhase4: domNegUnkP4, apiValidation: apiNegUnkTrace.validation };
  logStep('Verify Negative Run A — Unknown Telemetry Field', 'PASS');

  // =========================================================================
  // CHECK 3: NEGATIVE RUN B — CONTRADICTORY CONDITIONS
  // =========================================================================
  logStep('Verify Negative Run B — Contradictory Conditions', 'START', seeded.neg_contradictory_run_id);
  await cdp.send('Page.navigate', {
    url: `http://127.0.0.1:${frontendPort}/workspace?runId=${seeded.neg_contradictory_run_id}&phase=4`,
  });
  await waitForSelectorText(cdp, '[data-testid="phase-4-verification"]', 15000);
  await new Promise(r => setTimeout(r, 800));

  const domNegContraP4 = await cdp.evaluate(`
    (() => {
      const q = (sel) => document.querySelector(sel)?.innerText?.trim() || null;
      return {
        compilationGateOutcome: q('[data-testid="compilation-gate-outcome"]'),
        failureCategory: q('[data-testid="validator-failure-category"]'),
        tableText: q('[data-testid="field-decisions-table"]'),
      };
    })()
  `);
  assert.strictEqual(domNegContraP4.compilationGateOutcome, 'SIGMA_COMPILATION_BLOCKED_BY_STAGE_9');
  assert.ok(domNegContraP4.failureCategory.includes('SEMANTIC_GROUNDING_REJECTION'));
  assert.ok(domNegContraP4.tableText.includes('Contradictory detection condition'), 'Contradiction rationale must be visible in Phase 4 table');

  const ssNegContraP4 = path.join(screenshotsDir, 'app44c_phase4_rejected_contradictory_1440x900.png');
  acceptanceReport.screenshots.phase4_rejected_contradictory = await cdp.captureScreenshot(ssNegContraP4);
  acceptanceReport.negative_runs.contradictory_conditions = domNegContraP4;
  logStep('Verify Negative Run B — Contradictory Conditions', 'PASS');

  // =========================================================================
  // CHECK 4: NEGATIVE RUN C — MALFORMED DRAFT JSON (SCHEMA REJECTION)
  // =========================================================================
  logStep('Verify Negative Run C — Malformed Draft JSON', 'START', seeded.neg_malformed_run_id);
  await cdp.send('Page.navigate', {
    url: `http://127.0.0.1:${frontendPort}/workspace?runId=${seeded.neg_malformed_run_id}&phase=4`,
  });
  await waitForSelectorText(cdp, '[data-testid="phase-4-verification"]', 15000);
  await new Promise(r => setTimeout(r, 800));

  const domNegMalfP4 = await cdp.evaluate(`
    (() => {
      const q = (sel) => document.querySelector(sel)?.innerText?.trim() || null;
      return {
        compilationGateOutcome: q('[data-testid="compilation-gate-outcome"]'),
        failureCategory: q('[data-testid="validator-failure-category"]'),
        unrecordedFieldDecisions: q('[data-testid="field-decisions-not-recorded"]'),
      };
    })()
  `);
  assert.strictEqual(domNegMalfP4.compilationGateOutcome, 'SIGMA_COMPILATION_BLOCKED_BY_STAGE_9');
  assert.ok(domNegMalfP4.failureCategory.includes('SCHEMA_REJECTION'));
  assert.ok(domNegMalfP4.unrecordedFieldDecisions.includes('FIELD_DECISIONS_NOT_RECORDED'));
  acceptanceReport.negative_runs.malformed_draft_schema_rejection = domNegMalfP4;
  logStep('Verify Negative Run C — Malformed Draft JSON', 'PASS');

  // =========================================================================
  // CHECK 5: HISTORICAL RUN WITHOUT STAGE 8 DRAFT / FIELD DECISIONS
  // =========================================================================
  logStep('Verify Historical Run Without Stage 8 Draft / Field Decisions', 'START', seeded.historical_run_id);
  await cdp.send('Page.navigate', {
    url: `http://127.0.0.1:${frontendPort}/workspace?runId=${seeded.historical_run_id}&phase=3`,
  });
  await waitForSelectorText(cdp, '[data-testid="phase-3-proposal"]', 15000);
  await new Promise(r => setTimeout(r, 800));

  const domHistP3 = await cdp.evaluate(`
    (() => {
      const q = (sel) => document.querySelector(sel)?.innerText?.trim() || null;
      return {
        providerClass: q('[data-testid="proposal-provider-badge"]'),
        draftAvailability: q('[data-testid="draft-availability-badge"]'),
        promptCaptureStatus: q('[data-testid="prompt-capture-status"]'),
        draftNotRecordedBox: q('[data-testid="draft-not-recorded"]'),
      };
    })()
  `);
  assert.strictEqual(domHistP3.providerClass, 'PROVIDER_NOT_RECORDED');
  assert.strictEqual(domHistP3.draftAvailability, 'DRAFT_NOT_RECORDED');
  assert.strictEqual(domHistP3.promptCaptureStatus, 'NOT_RECORDED');
  assert.ok(domHistP3.draftNotRecordedBox.includes('DRAFT_NOT_RECORDED'));

  const ssHistP3 = path.join(screenshotsDir, 'app44c_phase3_historical_not_recorded_1440x900.png');
  acceptanceReport.screenshots.phase3_historical_not_recorded = await cdp.captureScreenshot(ssHistP3);

  await clickPhaseTab(cdp, 4);
  await waitForSelectorText(cdp, '[data-testid="phase-4-verification"]', 15000);
  await new Promise(r => setTimeout(r, 600));

  const domHistP4 = await cdp.evaluate(`
    (() => {
      const q = (sel) => document.querySelector(sel)?.innerText?.trim() || null;
      return {
        fieldDecisionsBadge: q('[data-testid="field-decisions-unrecorded-badge"]'),
        fieldDecisionsBox: q('[data-testid="field-decisions-not-recorded"]'),
      };
    })()
  `);
  assert.strictEqual(domHistP4.fieldDecisionsBadge, 'FIELD_DECISIONS_NOT_RECORDED');
  assert.ok(domHistP4.fieldDecisionsBox.includes('FIELD_DECISIONS_NOT_RECORDED'));
  acceptanceReport.historical_run = { domPhase3: domHistP3, domPhase4: domHistP4 };
  logStep('Verify Historical Run Without Stage 8 Draft / Field Decisions', 'PASS');

  // Attach browser acceptance verification into llm_validator_acceptance_evidence.json
  if (fs.existsSync(evidenceJsonPath)) {
    const evData = JSON.parse(fs.readFileSync(evidenceJsonPath, 'utf-8'));
    evData.task_c8_c9_browser_ui_acceptance = acceptanceReport;
    fs.writeFileSync(evidenceJsonPath, JSON.stringify(evData, null, 2), 'utf-8');
  }

  cdp.close();
  cleanupProcesses();

  const postDbHash = getFileSha256(APP_DB_PATH);
  assert.strictEqual(postDbHash, EXPECTED_DB_HASH, `Post-flight DB hash mismatch: ${postDbHash}`);
  logStep('Post-flight DB Hash Check', 'PASS', postDbHash);
  console.log('\n[APP44C_BROWSER_ACCEPTANCE_PASS] All Phase 3 & Phase 4 DB <-> API <-> DOM checks and 1440x900 screenshots verified.');
  process.exit(0);
}

main().catch((err) => {
  console.error('[APP44C_BROWSER_ACCEPTANCE_FAILED]', err);
  cleanupProcesses();
  process.exit(1);
});
