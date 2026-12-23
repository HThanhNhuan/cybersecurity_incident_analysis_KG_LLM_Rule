// scripts/verify_app44b_kg_ablation.cjs
// APP-4.4B Knowledge Graph Contribution & Paired Ablation Evaluation Acceptance Harness
// Verifies:
// - Controlled Arm A vs Arm B isolation
// - Upstream retrieval equality invariant
// - Real HTTP API responses (/research/ablation-results, /tickets/{id}/research-ablation)
// - Frontend Vue rendering at 1440x900 via Chrome CDP
// - 1440x900 screenshots of Comparison and Ablation views
// - data/app.db SHA-256 invariant (10555ae76997e10866a22c0413d2fb7f4fa142bf5986a81e17c090a0ad9965ec)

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

const evidenceJsonPath = path.join(repoRoot, 'docs', 'frontend', 'app44_scientific_completeness', 'kg_paired_ablation_results.json');
const WebSocket = require(path.join(frontendDir, 'node_modules', 'ws'));

const PYTHON_PATH = path.join(repoRoot, '.venv', 'Scripts', 'python.exe');
const UVICORN_PATH = path.join(repoRoot, '.venv', 'Scripts', 'uvicorn.exe');
const NODE_PATH = 'C:\\Program Files\\nodejs_backup\\node.exe';
const CHROME_PATH = 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe';
const VITE_PATH = path.join(frontendDir, 'node_modules', 'vite', 'bin', 'vite.js');

const APP_DB_PATH = path.join(repoRoot, 'data', 'app.db');
const EXPECTED_DB_HASH = '10555ae76997e10866a22c0413d2fb7f4fa142bf5986a81e17c090a0ad9965ec';
const TEMP_DB_PATH = path.join(os.tmpdir(), `sigmagen_app44b_acceptance_${Date.now()}_${process.pid}.db`);

const GLOBAL_TIMEOUT_MS = 150000;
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

function checkPortAvailable(port) {
  return new Promise((resolve) => {
    const s = net.createServer();
    s.once('error', (err) => {
      resolve({ available: false, error: err.code });
    });
    s.once('listening', () => {
      s.close(() => resolve({ available: true }));
    });
    s.listen(port, '127.0.0.1');
  });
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

function postJson(urlStr, bodyObj) {
  return new Promise((resolve, reject) => {
    const data = JSON.stringify(bodyObj || {});
    const url = new URL(urlStr);
    const req = http.request(
      {
        hostname: url.hostname,
        port: url.port,
        path: url.pathname + url.search,
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Content-Length': Buffer.byteLength(data),
        },
      },
      (res) => {
        let respData = '';
        res.on('data', chunk => respData += chunk);
        res.on('end', () => {
          try {
            if (res.statusCode >= 400) {
              reject(new Error(`HTTP ${res.statusCode} from ${urlStr}: ${respData}`));
            } else {
              resolve(JSON.parse(respData));
            }
          } catch (e) {
            reject(e);
          }
        });
      }
    );
    req.on('error', reject);
    req.write(data);
    req.end();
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
    return validatePngDimensions(filePath, width);
  }

  close() {
    if (this.ws) {
      this.ws.close();
      this.ws = null;
    }
  }
}

async function main() {
  console.log('================================================================');
  console.log('SIGMAGEN APP-4.4B: KNOWLEDGE GRAPH CONTRIBUTION ABLATION HARNESS');
  console.log('================================================================');

  let cdp = null;

  try {
    // 0. Pre-Flight Invariant
    logStep('Pre-Flight DB Invariant Check', 'START');
    const preDbHash = getFileSha256(APP_DB_PATH);
    console.log(`[Baseline] data/app.db initial hash: ${preDbHash}`);
    if (preDbHash !== EXPECTED_DB_HASH) {
      throw new Error(`Database SHA-256 mismatch before test! Expected ${EXPECTED_DB_HASH}, got ${preDbHash}`);
    }
    logStep('Pre-Flight DB Invariant Check', 'DONE', `hash=${preDbHash}`);

    // 1. Setup isolated database copy
    logStep('Setup Isolated Temp DB', 'START');
    fs.copyFileSync(APP_DB_PATH, TEMP_DB_PATH);
    console.log(`[Setup] Created temp isolated DB at: ${TEMP_DB_PATH}`);
    logStep('Setup Isolated Temp DB', 'DONE');

    // 2. Ensure Paired Results JSON exists and passes Scientific Validity Checks
    logStep('Verify Paired Results Artifact & Negative Controls', 'START');
    if (!fs.existsSync(evidenceJsonPath)) {
      console.log('[Run] Generating paired ablation results...');
      execSync(`"${PYTHON_PATH}" "${path.join(repoRoot, 'scripts', 'run_app44b_paired_ablation.py')}"`, {
        cwd: repoRoot,
        env: Object.assign({}, process.env, { PYTHONPATH: repoRoot }),
        encoding: 'utf-8',
        timeout: 60000,
      });
    }
    assert(fs.existsSync(evidenceJsonPath), `Artifact missing: ${evidenceJsonPath}`);
    const resultsData = JSON.parse(fs.readFileSync(evidenceJsonPath, 'utf-8'));
    assert.strictEqual(resultsData.total_paired_experiments, 10, 'Must contain exactly 10 pairs');
    assert.strictEqual(resultsData.overall_scientific_verdict, 'MIXED_BY_METRIC', 'Overall verdict must reflect dimension disagreement');
    assert.ok(resultsData.scientific_dimensions, 'Must include dimension-specific scientific verdicts');
    assert.strictEqual(resultsData.scientific_dimensions.RETRIEVAL_EFFECTIVENESS.verdict, 'MEASURABLE_REGRESSION');
    assert.strictEqual(resultsData.scientific_dimensions.SIGMA_DETECTION_LOGIC_EFFECT.verdict, 'NO_OBSERVED_DIFFERENCE');
    assert.strictEqual(resultsData.scientific_dimensions.EMPIRICAL_DETECTION_EFFECTIVENESS.verdict, 'INSUFFICIENT_EVIDENCE');
    assert.strictEqual(resultsData.scientific_dimensions.LATENCY_OVERHEAD.verdict, 'INSUFFICIENT_EVIDENCE');

    // Run 15 Scientific Validity, Negative Control & Derived Verdict Tests
    const validityOut = execSync(
      `"${PYTHON_PATH}" -c "import sys, tempfile, pytest; from pathlib import Path; sys.path.insert(0, r'${repoRoot}'); import tests.test_app44b_scientific_validity as t; [getattr(t, n)(Path(tempfile.mkdtemp())) if 'tmp_path' in getattr(t, n).__code__.co_varnames else (getattr(t, n)(pytest.MonkeyPatch()) if 'monkeypatch' in getattr(t, n).__code__.co_varnames else getattr(t, n)()) for n in sorted(dir(t)) if n.startswith('test_')]; print('NEGATIVE_CONTROLS_OK')"`,
      { cwd: repoRoot, encoding: 'utf-8', timeout: 30000 }
    );
    assert.ok(validityOut.includes('NEGATIVE_CONTROLS_OK'), 'All 15 scientific validity and derived verdict tests must pass');
    logStep('Verify Paired Results Artifact & Negative Controls', 'DONE', `total_pairs=${resultsData.total_paired_experiments}`);

    // 3. Check ports
    logStep('Port Availability Check', 'START');
    for (const p of [8000, 5173, 9228]) {
      const chk = await checkPortAvailable(p);
      if (!chk.available) {
        throw new Error(`Port ${p} is not available: ${chk.error || 'in use'}`);
      }
    }
    logStep('Port Availability Check', 'DONE');

    // 4. Start FastAPI backend with TEMP_DB_PATH
    logStep('FastAPI Backend Launch', 'START');
    const backendEnv = Object.assign({}, process.env, {
      APP_DATABASE_URL: `sqlite:///${TEMP_DB_PATH.replace(/\\/g, '/')}`,
      PYTHONPATH: repoRoot,
      RESEARCH_RUNTIME_ENABLED: 'true',
      CONTROLLED_LLM_ENABLED: 'true',
      OPENAI_LIVE_ENABLED: 'false',
      GEMINI_LIVE_ENABLED: 'false',
      ALLOW_CONTROLLED_ABLATION_PROVIDER: 'true',
    });
    const backendProc = spawn(UVICORN_PATH, ['backend.api.main:app', '--host', '127.0.0.1', '--port', '8000', '--log-level', 'warning'], {
      cwd: repoRoot,
      env: backendEnv,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    backendProc.stderr.on('data', (d) => {
      const s = d.toString();
      if (!s.includes('INFO:') && !s.includes('WARNING:')) {
        console.error('[BACKEND STDERR]', s.trim());
      }
    });
    spawnedProcesses.push(backendProc);

    await waitForHttp('http://127.0.0.1:8000/api/v1/health', 25000);
    logStep('FastAPI Backend Launch', 'DONE');

    // 5. Test Backend API Endpoints (Task B3–B8 & Validity Verifications)
    logStep('API Check 1: GET /research/ablation-results', 'START');
    const apiSuite = await fetchJson('http://127.0.0.1:8000/api/v1/research/ablation-results');
    assert.strictEqual(apiSuite.suite_name, 'APP-4.4B Knowledge Graph Paired Ablation Evaluation');
    assert.strictEqual(apiSuite.total_paired_experiments, 10);
    assert.strictEqual(apiSuite.overall_scientific_verdict, 'MIXED_BY_METRIC');
    assert.strictEqual(apiSuite.successful_pairs_count, 7);
    assert.strictEqual(apiSuite.failed_pairs_count, 3);
    assert.strictEqual(apiSuite.classification_breakdown.SAME_CONTEXT_SAME_RULE, 6);
    assert.strictEqual(apiSuite.classification_breakdown.DIFFERENT_CONTEXT_SAME_RULE, 1);
    assert.strictEqual(apiSuite.classification_breakdown.BOTH_ARMS_FAILED, 3);
    assert.strictEqual(apiSuite.grounded_retrieval_holdout_summary.provenance_type, 'REUSED_FROZEN_RESEARCH_EVIDENCE');
    assert.strictEqual(apiSuite.grounded_retrieval_holdout_summary.flat_mean_precision_at_10, 0.23);
    assert.strictEqual(apiSuite.grounded_retrieval_holdout_summary.kg_mean_precision_at_10, 0.21);
    assert.strictEqual(apiSuite.grounded_retrieval_holdout_summary.flat_mean_recall_at_10, 0.8);
    assert.strictEqual(apiSuite.grounded_retrieval_holdout_summary.kg_mean_recall_at_10, 0.7833);

    // Assert dynamic archived run flags (absent from fresh TEMP_DB_PATH)
    for (const p of apiSuite.pairs) {
      assert.strictEqual(p.flat_run_live_in_db, false, `Pair ${p.ticket_id} flat_run_live_in_db must be false`);
      assert.strictEqual(p.kg_run_live_in_db, false, `Pair ${p.ticket_id} kg_run_live_in_db must be false`);
      assert.ok(p.flat_arm_archive && p.kg_arm_archive, `Pair ${p.ticket_id} must include full archived run records`);
    }
    logStep('API Check 1: GET /research/ablation-results', 'DONE', 'Schema, dimensions, holdout, and archive flags asserted');

    logStep('API Check 2: POST /tickets/TICKET-LIVE-E2E-002/research-ablation', 'START');
    const liveAblation = await postJson('http://127.0.0.1:8000/api/v1/tickets/TICKET-LIVE-E2E-002/research-ablation');
    assert.ok(liveAblation.flat_run_id, 'Must produce flat_run_id');
    assert.ok(liveAblation.kg_run_id, 'Must produce kg_run_id');
    assert.notStrictEqual(liveAblation.flat_run_id, liveAblation.kg_run_id, 'Arm run IDs must be distinct');
    assert.strictEqual(liveAblation.evidence_difference.upstream_retrieval_identical, true, 'Upstream retrieval must be identical');
    assert.strictEqual(liveAblation.evidence_difference.kg_only_fusion_evidence_count, 2, 'Must discover 2 KG-only fusion items');
    assert.strictEqual(liveAblation.evidence_difference.shared_fusion_evidence_count, 8, 'Must share 8 fusion items');
    assert.strictEqual(liveAblation.flat_metrics.spec_verification_status, 'VERIFIED');
    assert.strictEqual(liveAblation.kg_metrics.spec_verification_status, 'VERIFIED');
    logStep('API Check 2: POST /tickets/TICKET-LIVE-E2E-002/research-ablation', 'DONE', 'Context difference and verification asserted');

    logStep('API Check 3: POST /tickets/TICKET-DEMO-FINAL-001/research-ablation (Failed Arm Retention)', 'START');
    const failedAblation = await postJson('http://127.0.0.1:8000/api/v1/tickets/TICKET-DEMO-FINAL-001/research-ablation');
    assert.strictEqual(failedAblation.flat_metrics.spec_verification_status, 'NEEDS_REVISION');
    assert.strictEqual(failedAblation.kg_metrics.spec_verification_status, 'NEEDS_REVISION');
    assert.strictEqual(failedAblation.flat_metrics.sigma_conformance_status, 'SKIPPED');
    assert.strictEqual(failedAblation.kg_metrics.sigma_conformance_status, 'SKIPPED');
    logStep('API Check 3: POST /tickets/TICKET-DEMO-FINAL-001/research-ablation', 'DONE', 'Failed arm preservation asserted');

    // 6. Start Vite Frontend
    logStep('Vite Frontend Launch', 'START');
    const viteProc = spawn(NODE_PATH, [VITE_PATH, '--host', '127.0.0.1', '--port', '5173'], {
      cwd: frontendDir,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    spawnedProcesses.push(viteProc);
    await waitForHttp('http://127.0.0.1:5173', 25000);
    logStep('Vite Frontend Launch', 'DONE');

    // 7. Launch Chrome Headless
    logStep('Chrome CDP Launch', 'START');
    const chromeProc = spawn(CHROME_PATH, [
      '--headless=new',
      '--remote-debugging-port=9228',
      '--window-size=1440,900',
      '--disable-gpu',
      '--no-sandbox',
      '--disable-extensions',
      'about:blank',
    ], { stdio: 'ignore' });
    spawnedProcesses.push(chromeProc);

    const wsUrl = await getChromeDebugTarget(9228);
    cdp = new CdpClient(wsUrl);
    await cdp.connect();
    await cdp.send('Page.enable');
    await cdp.send('Runtime.enable');
    await cdp.send('Emulation.setDeviceMetricsOverride', {
      width: 1440,
      height: 900,
      deviceScaleFactor: 1,
      mobile: false,
    });
    logStep('Chrome CDP Launch', 'DONE');

    // 8. Navigate to Research Page with tab=comparison
    logStep('UI Check 1: Navigate to Comparison View', 'START');
    await cdp.send('Page.navigate', { url: 'http://127.0.0.1:5173/research?tab=comparison' });

    await withTimeout(
      (async () => {
        while (true) {
          const el = await cdp.evaluate(`!!document.querySelector('[data-testid="no-kg-vs-kg-comparison-view"]')`);
          if (el) break;
          await new Promise(r => setTimeout(r, 200));
        }
      })(),
      15000,
      'Wait for no-kg-vs-kg-comparison-view'
    );

    // Verify Verdict Badge, Dimensions Matrix, Provider Sensitivity, and Holdout Provenance
    const verdictText = await cdp.evaluate(`document.querySelector('[data-testid="overall-verdict-badge"]')?.innerText`);
    console.log(`[UI Verdict Badge]: ${verdictText}`);
    assert.ok(verdictText && verdictText.includes('MIXED_BY_METRIC'), `Expected MIXED_BY_METRIC in badge, got: ${verdictText}`);

    const totalPairsKpi = await cdp.evaluate(`document.querySelector('[data-testid="kpi-total-pairs"]')?.innerText`);
    assert.strictEqual(totalPairsKpi?.trim(), '10', 'KPI total pairs must render 10');

    const holdoutProv = await cdp.evaluate(`document.querySelector('[data-testid="holdout-provenance"]')?.innerText`);
    assert.ok(holdoutProv && holdoutProv.includes('REUSED_FROZEN_RESEARCH_EVIDENCE'), `Expected REUSED_FROZEN_RESEARCH_EVIDENCE, got: ${holdoutProv}`);

    const holdoutImprovedDefault = await cdp.evaluate(`document.querySelector('[data-testid="holdout-improved"]')?.innerText`);
    assert.strictEqual(holdoutImprovedDefault?.trim(), '0 (0%)', `Expected 0 (0%), got: ${holdoutImprovedDefault}`);

    // Focused test of formatQueryCountWithPct on live Vue component instance (nonzero, non-integer, zero denominator, null)
    const pctTestResults = await cdp.evaluate(`(() => {
      const el = document.querySelector('[data-testid="no-kg-vs-kg-comparison-view"]');
      const vm = el && el.__vueParentComponent;
      const fn = vm?.exposed?.formatQueryCountWithPct || vm?.setupState?.formatQueryCountWithPct;
      if (!fn) return null;
      return {
        nonzero_3_of_10: fn(3, 10),
        nonzero_1_of_3: fn(1, 3),
        zero_of_10: fn(0, 10),
        zero_denominator: fn(2, 0),
        missing_count: fn(null, 10),
        missing_total: fn(3, null),
      };
    })()`);
    console.log('[UI Percentage Calculation Test]:', JSON.stringify(pctTestResults));
    assert.ok(pctTestResults, 'formatQueryCountWithPct must be accessible on component');
    assert.strictEqual(pctTestResults.nonzero_3_of_10, '3 (30%)');
    assert.strictEqual(pctTestResults.nonzero_1_of_3, '1 (33.3%)');
    assert.strictEqual(pctTestResults.zero_of_10, '0 (0%)');
    assert.strictEqual(pctTestResults.zero_denominator, 'N/A');
    assert.strictEqual(pctTestResults.missing_count, 'N/A');
    assert.strictEqual(pctTestResults.missing_total, 'N/A');

    const holdoutRecall = await cdp.evaluate(`document.querySelector('[data-testid="holdout-recall-summary"]')?.innerText`);
    assert.ok(holdoutRecall && holdoutRecall.includes('0.8') && holdoutRecall.includes('0.7833'), `Expected 0.8 -> 0.7833 recall summary, got: ${holdoutRecall}`);

    const dimMatrixPresent = await cdp.evaluate(`!!document.querySelector('[data-testid="scientific-dimensions-matrix"]')`);
    assert.strictEqual(dimMatrixPresent, true, 'Scientific dimensions matrix must render');

    const latDimVerdict = await cdp.evaluate(`document.querySelector('[data-testid="dimension-verdict-LATENCY_OVERHEAD"]')?.innerText`);
    assert.strictEqual(latDimVerdict?.trim(), 'INSUFFICIENT_EVIDENCE', `Expected LATENCY_OVERHEAD verdict INSUFFICIENT_EVIDENCE, got: ${latDimVerdict}`);

    const sensVerdict = await cdp.evaluate(`document.querySelector('[data-testid="provider-sensitivity-verdict"]')?.innerText`);
    assert.ok(sensVerdict && sensVerdict.includes('PREDICATE_INSENSITIVE_TICKET_DERIVED_CONTROLLED_PROVIDER'), `Expected sensitivity verdict, got: ${sensVerdict}`);

    const ss1Path = path.join(screenshotsDir, '01_app44b_comparison_overview_1440x900.png');
    const ss1Dim = await cdp.captureScreenshot(ss1Path, 1440, 900);
    console.log(`[Screenshot 1]: ${path.basename(ss1Path)} (${ss1Dim.width}x${ss1Dim.height})`);
    logStep('UI Check 1: Navigate to Comparison View', 'DONE');

    // 9. Inspect Pair TICKET-LIVE-E2E-002 (Context Diff, Null Telemetry F1, Real Unlabelled Match Count, Archived Inspector)
    logStep('UI Check 2: Inspect Pair TICKET-LIVE-E2E-002', 'START');
    await cdp.evaluate(`document.querySelector('[data-testid="pair-pill-TICKET-LIVE-E2E-002"]')?.click()`);
    await new Promise(r => setTimeout(r, 800));

    const activePairId = await cdp.evaluate(`document.querySelector('.pair-identity-bar .val')?.innerText`);
    console.log(`[Active Pair ID]: ${activePairId}`);

    const kgOnlyCount = await cdp.evaluate(`document.querySelector('[data-testid="kg-only-context-count"]')?.innerText`);
    console.log(`[KG Only Context Count]: ${kgOnlyCount}`);
    assert.ok(kgOnlyCount && kgOnlyCount.includes('2 items'), 'Must display 2 items in KG-only context slots');

    const kgOnlyTag = await cdp.evaluate(`!!document.querySelector('[data-testid="kg-only-tag"]')`);
    assert.strictEqual(kgOnlyTag, true, 'Must display KG INTRODUCED pill tag');

    const telStatus = await cdp.evaluate(`document.querySelector('[data-testid="telemetry-eval-status"]')?.innerText`);
    assert.strictEqual(telStatus?.trim(), 'DETECTION_EFFECTIVENESS_NOT_EVALUATED', 'Unlabelled operational ticket must render DETECTION_EFFECTIVENESS_NOT_EVALUATED');

    const f1DeltaText = await cdp.evaluate(`document.querySelector('[data-testid="telemetry-f1-delta"]')?.innerText`);
    assert.ok(f1DeltaText && f1DeltaText.includes('NOT_EVALUATED (null)'), `Missing F1 delta must render NOT_EVALUATED (null), got: ${f1DeltaText}`);

    const matchCountsText = await cdp.evaluate(`document.querySelector('[data-testid="unlabelled-match-counts"]')?.innerText`);
    assert.strictEqual(matchCountsText?.trim(), '17 / 17', `Actual MDE replay match counts for E2E-002 must be 17 / 17, got: ${matchCountsText}`);

    const archivedBadge = await cdp.evaluate(`!!document.querySelector('[data-testid="flat-archived-badge"]')`);
    assert.strictEqual(archivedBadge, true, 'Must display ARCHIVED SNAPSHOT RUN badge when run is absent from live DB');

    await cdp.evaluate(`document.querySelector('[data-testid="inspect-archived-flat-btn"]')?.click()`);
    await new Promise(r => setTimeout(r, 500));
    const archivedDrawerOpen = await cdp.evaluate(`!!document.querySelector('[data-testid="archived-run-inspector"]')`);
    assert.strictEqual(archivedDrawerOpen, true, 'Archived experiment inspector drawer must open without broken link');

    const ss2Path = path.join(screenshotsDir, '02_app44b_e2e002_context_diff_1440x900.png');
    const ss2Dim = await cdp.captureScreenshot(ss2Path, 1440, 900);
    console.log(`[Screenshot 2]: ${path.basename(ss2Path)} (${ss2Dim.width}x${ss2Dim.height})`);
    logStep('UI Check 2: Inspect Pair TICKET-LIVE-E2E-002', 'DONE');

    // 10. Switch to Tab 2 (Controlled Ablation Tab) and assert compatibility
    logStep('UI Check 3: Controlled Ablation Tab', 'START');
    await cdp.evaluate(`document.getElementById('tab-ablation')?.click()`);
    await new Promise(r => setTimeout(r, 800));

    const ablationTitle = await cdp.evaluate(`document.querySelector('.ablation-methodology-banner')?.innerText`);
    assert.ok(ablationTitle, 'Ablation methodology banner must be present');

    const ss3Path = path.join(screenshotsDir, '03_app44b_controlled_ablation_tab_1440x900.png');
    const ss3Dim = await cdp.captureScreenshot(ss3Path, 1440, 900);
    console.log(`[Screenshot 3]: ${path.basename(ss3Path)} (${ss3Dim.width}x${ss3Dim.height})`);
    logStep('UI Check 3: Controlled Ablation Tab', 'DONE');

    console.log('\n================================================================');
    console.log('ALL API AND UI CHECKS PASSED SUCCESSFULLY!');
    console.log('================================================================');

  } finally {
    if (cdp) cdp.close();
    cleanupProcesses();

    // 11. Post-Flight DB Invariant Check
    logStep('Post-Flight DB Invariant Check', 'START');
    const postDbHash = getFileSha256(APP_DB_PATH);
    console.log(`[Verification] data/app.db final hash: ${postDbHash}`);
    if (postDbHash !== EXPECTED_DB_HASH) {
      console.error(`[CRITICAL INVARIANT VIOLATION] data/app.db was modified during verification! Expected ${EXPECTED_DB_HASH}, got ${postDbHash}`);
      process.exit(1);
    }
    logStep('Post-Flight DB Invariant Check', 'DONE', `hash=${postDbHash}`);
    console.log('\n>>> FINAL VERDICT: APP44B_PASS <<<\n');
  }
}

main().catch((err) => {
  console.error('\n[FATAL ERROR IN HARNESS]:', err);
  cleanupProcesses();
  process.exit(1);
});
