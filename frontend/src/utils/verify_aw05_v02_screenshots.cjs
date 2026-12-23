/**
 * scripts/verify_aw05_v02_screenshots.cjs
 * Visual verification & screenshot capture for SIGMAGEN_AW05_V02_SCIENTIFIC_EXPLAINABILITY_IMPLEMENTATION.
 *
 * Captures 6 responsive viewports:
 * - 1920x1080 (Desktop FHD)
 * - 1440x900 (MacBook Pro)
 * - 1280x800 (Laptop)
 * - 1024x768 (Tablet Landscape)
 * - 768x1024 (Tablet Portrait)
 * - 390x844 (Mobile Phone)
 *
 * Covers Scenarios:
 * - RUN B: 5922df6c-0079-4b2c-8ff2-6a50662e67b3 (TICKET-DEMO-LIVE-PWSH-001, Scenario A / CTI mapping)
 * - RUN 2cda: 2cda433c-d82c-4599-8a86-4f531f021dcd (Scenario C / Frozen benchmark)
 * - RUN D4: e68641cb-f540-406e-b1ee-4acb631b3754 (Scenario G / Stage 9 rejection)
 * - RUN D5: ef868095-2b6d-401a-9e7e-9d5714bc1141 (Scenario G / Stage 9 rejection, taxonomy mismatch)
 * - Standalone Prototype AW_05_V02/index.html comparison
 */

const http = require('http');
const net = require('net');
const os = require('os');
const { spawn, execSync } = require('child_process');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const repoRoot = path.resolve(__dirname, '..');
const frontendDir = path.join(repoRoot, 'frontend');
const outputDir = path.join(repoRoot, 'docs', 'frontend', 'aw05_v02_implementation');
const screenshotsDir = path.join(outputDir, 'screenshots');
fs.mkdirSync(screenshotsDir, { recursive: true });

const scratchDir = path.join(repoRoot, 'scratch');
fs.mkdirSync(scratchDir, { recursive: true });

const WebSocket = require(path.join(frontendDir, 'node_modules', 'ws'));

const PYTHON_PATH = path.join(repoRoot, '.venv', 'Scripts', 'python.exe');
const CHROME_PATH = 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe';
const VITE_PATH = path.join(frontendDir, 'node_modules', 'vite', 'bin', 'vite.js');

const APP_DB_PATH = path.join(repoRoot, 'data', 'app.db');
const TEMP_DB_PATH = path.join(scratchDir, `sigmagen_aw05_v02_${Date.now()}_${process.pid}.db`);

function getFileSha256(filePath) {
  const content = fs.readFileSync(filePath);
  return crypto.createHash('sha256').update(content).digest('hex');
}

const INITIAL_DB_HASH = getFileSha256(APP_DB_PATH);
console.log(`[AW05-V02-AUDIT] Pre-verification DB SHA-256: ${INITIAL_DB_HASH}`);

// Copy DB to isolated temp file
fs.copyFileSync(APP_DB_PATH, TEMP_DB_PATH);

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
  console.log('[Cleanup] Terminating spawned processes...');
  while (spawnedProcesses.length > 0) {
    const proc = spawnedProcesses.pop();
    safeKillPid(proc);
  }
  if (fs.existsSync(TEMP_DB_PATH)) {
    try {
      fs.unlinkSync(TEMP_DB_PATH);
    } catch {}
  }
  const FINAL_DB_HASH = getFileSha256(APP_DB_PATH);
  console.log(`[AW05-V02-AUDIT] Post-verification DB SHA-256: ${FINAL_DB_HASH}`);
  if (FINAL_DB_HASH !== INITIAL_DB_HASH) {
    console.error('FATAL: Database hash changed during verification!');
    process.exit(1);
  } else {
    console.log('[AW05-V02-AUDIT] Baseline DB integrity verified intact.');
  }
}

process.on('exit', cleanupProcesses);
process.on('SIGINT', () => { cleanupProcesses(); process.exit(1); });
process.on('SIGTERM', () => { cleanupProcesses(); process.exit(1); });

function waitForHttp(url, timeoutMs = 60000) {
  const start = Date.now();
  return new Promise((resolve, reject) => {
    function check() {
      const req = http.get(url, (res) => {
        if (res.statusCode && res.statusCode < 500) {
          resolve(true);
        } else {
          retry();
        }
      });
      req.on('error', retry);
      req.setTimeout(1500, () => { req.destroy(); retry(); });
    }
    function retry() {
      if (Date.now() - start > timeoutMs) {
        reject(new Error(`Timed out waiting for HTTP ${url}`));
      } else {
        setTimeout(check, 500);
      }
    }
    check();
  });
}

class CdpClient {
  constructor(wsUrl) {
    this.wsUrl = wsUrl;
    this.id = 1;
    this.callbacks = new Map();
  }

  connect() {
    return new Promise((resolve, reject) => {
      this.ws = new WebSocket(this.wsUrl);
      this.ws.on('open', resolve);
      this.ws.on('error', reject);
      this.ws.on('message', (msg) => {
        const data = JSON.parse(msg.toString());
        if (data.id && this.callbacks.has(data.id)) {
          const { res, rej } = this.callbacks.get(data.id);
          this.callbacks.delete(data.id);
          if (data.error) rej(data.error);
          else res(data.result);
        }
      });
    });
  }

  send(method, params = {}) {
    return new Promise((res, rej) => {
      const id = this.id++;
      this.callbacks.set(id, { res, rej });
      this.ws.send(JSON.stringify({ id, method, params }));
    });
  }

  async evaluate(expression) {
    const res = await this.send('Runtime.evaluate', {
      expression,
      returnByValue: true,
      awaitPromise: true,
    });
    return res && res.result ? res.result.value : null;
  }

  async waitForSelector(selector, timeoutMs = 15000) {
    const start = Date.now();
    while (Date.now() - start < timeoutMs) {
      const exists = await this.evaluate(`!!document.querySelector('${selector}')`);
      if (exists) return true;
      await new Promise((r) => setTimeout(r, 200));
    }
    const curUrl = await this.evaluate('window.location.href');
    const bodyText = await this.evaluate('document.body.innerText');
    console.error(`[TIMEOUT] URL=${curUrl}\nBody text sample:\n${bodyText ? bodyText.slice(0, 500) : 'none'}`);
    throw new Error(`Timeout waiting for selector: ${selector}`);
  }

  async setViewport(width, height) {
    await this.send('Emulation.setDeviceMetricsOverride', {
      width,
      height,
      deviceScaleFactor: 1,
      mobile: false,
    });
  }

  async captureScreenshot(outputPath, fullPage = true) {
    let clip = undefined;
    if (fullPage) {
      const metrics = await this.send('Page.getLayoutMetrics');
      const width = Math.ceil(metrics.contentSize.width);
      const height = Math.ceil(metrics.contentSize.height);
      await this.setViewport(width, height);
      clip = { x: 0, y: 0, width, height, scale: 1 };
    }
    const shot = await this.send('Page.captureScreenshot', { format: 'png', clip });
    fs.writeFileSync(outputPath, Buffer.from(shot.data, 'base64'));
    console.log(`  [Screenshot Saved] -> ${path.basename(outputPath)} (${fs.statSync(outputPath).size} bytes)`);
  }

  async close() {
    if (this.ws) {
      this.ws.close();
    }
  }
}

async function run() {
  const backendPort = 8000;
  const frontendPort = 5173;
  const chromePort = 9222;

  console.log(`[Ports] Backend: ${backendPort}, Frontend: ${frontendPort}, Chrome CDP: ${chromePort}`);

  try {
    execSync('powershell -Command "Get-NetTCPConnection -LocalPort 8000,5173,9222,8085 -ErrorAction SilentlyContinue | ForEach-Object { Stop-Process -Id $_.OwningProcess -Force -ErrorAction SilentlyContinue }"', { stdio: 'ignore' });
  } catch {}

  // 1. Check if backend is already running on 8000
  let backendProc = null;
  try {
    await waitForHttp(`http://127.0.0.1:${backendPort}/api/v1/system/health`, 1500);
    console.log('[Backend] Existing server responding on 8000.');
  } catch {
    console.log('[Backend] Spawning FastAPI backend server...');
    const backendEnv = Object.assign({}, process.env, {
      APP_DATABASE_URL: `sqlite:///${TEMP_DB_PATH.replace(/\\/g, '/')}`,
      PYTHONPATH: repoRoot,
      RESEARCH_RUNTIME_ENABLED: 'true',
      OPENAI_LIVE_ENABLED: 'false',
      GEMINI_LIVE_ENABLED: 'false',
      CONTROLLED_LLM_ENABLED: 'true',
      LLM_PROVIDER: 'controlled',
      PYTHONUNBUFFERED: '1',
    });
    backendProc = spawn(
      PYTHON_PATH,
      ['-u', '-m', 'uvicorn', 'backend.api.main:app', '--host', '127.0.0.1', '--port', String(backendPort)],
      { cwd: repoRoot, env: backendEnv, stdio: ['ignore', 'pipe', 'pipe'] }
    );
    backendProc.stdout.on('data', (d) => console.log('[Uvicorn-Out]', d.toString().trim()));
    backendProc.stderr.on('data', (d) => console.error('[Uvicorn-Err]', d.toString().trim()));
    spawnedProcesses.push(backendProc);
    await waitForHttp(`http://127.0.0.1:${backendPort}/api/v1/system/health`, 30000);
    console.log('[Backend] Server ready.');
  }

  // 2. Start Vite dev server on strict 5173
  console.log('[Frontend] Spawning Vite dev server on port 5173...');
  const frontendProc = spawn(
    'node',
    [VITE_PATH, '--port', String(frontendPort), '--host', '127.0.0.1', '--strictPort'],
    {
      cwd: frontendDir,
      env: Object.assign({}, process.env, {
        VITE_API_BASE_URL: `http://127.0.0.1:${backendPort}/api/v1`,
        VITE_API_URL: `http://127.0.0.1:${backendPort}`,
      }),
      stdio: ['ignore', 'pipe', 'pipe'],
    }
  );
  spawnedProcesses.push(frontendProc);
  await waitForHttp(`http://127.0.0.1:${frontendPort}`, 30000);
  console.log('[Frontend] Dev server ready.');

  // 3. Start static server for AW_05_V02 on port 8085
  const staticServer = http.createServer((req, res) => {
    let reqPath = req.url.split('?')[0];
    if (reqPath === '/' || reqPath === '') reqPath = '/index.html';
    const filePath = path.join(repoRoot, 'AW_05_V02', reqPath);
    if (fs.existsSync(filePath) && fs.statSync(filePath).isFile()) {
      const ext = path.extname(filePath);
      const mimeTypes = {
        '.html': 'text/html',
        '.css': 'text/css',
        '.js': 'application/javascript',
        '.json': 'application/json',
        '.png': 'image/png',
      };
      res.writeHead(200, { 'Content-Type': mimeTypes[ext] || 'application/octet-stream' });
      fs.createReadStream(filePath).pipe(res);
    } else {
      res.writeHead(404);
      res.end('Not found');
    }
  });
  staticServer.listen(8085, '127.0.0.1');
  console.log('[Static Server] Serving AW_05_V02 on http://127.0.0.1:8085');

  // 4. Launch headless Chrome with CDP
  console.log('[Chrome] Spawning headless Chrome...');
  const chromeUserDataDir = path.join(scratchDir, `chrome_cdp_${Date.now()}`);
  fs.mkdirSync(chromeUserDataDir, { recursive: true });

  const chromeProc = spawn(CHROME_PATH, [
    `--remote-debugging-port=${chromePort}`,
    '--headless=new',
    '--disable-gpu',
    '--no-sandbox',
    '--disable-setuid-sandbox',
    `--user-data-dir=${chromeUserDataDir}`,
    'about:blank',
  ], { stdio: ['ignore', 'pipe', 'pipe'] });
  spawnedProcesses.push(chromeProc);

  await new Promise((r) => setTimeout(r, 2000));

  // Connect to Chrome CDP
  console.log('[Chrome CDP] Querying version...');
  const versionRes = await new Promise((resolve, reject) => {
    http.get(`http://127.0.0.1:${chromePort}/json/version`, (res) => {
      let data = '';
      res.on('data', (c) => (data += c));
      res.on('end', () => resolve(JSON.parse(data)));
    }).on('error', reject);
  });

  const cdp = new CdpClient(versionRes.webSocketDebuggerUrl);
  await cdp.connect();
  console.log('[Chrome CDP] Connected successfully.');

  await cdp.send('Page.enable');
  await cdp.send('Runtime.enable');
  await cdp.send('DOM.enable');

  // Helper to switch to Phase 3
  async function ensurePhase3() {
    await cdp.evaluate(`
      (() => {
        const btns = Array.from(document.querySelectorAll('button, [role="tab"], nav > *'));
        const p3Btn = btns.find(b => b.innerText && (b.innerText.includes('Proposal') || b.innerText.includes('Phase 3') || b.innerText.includes('03')));
        if (p3Btn) p3Btn.click();
      })()
    `);
    await new Promise((r) => setTimeout(r, 1200));
  }

  // --- 1. CAPTURE RUN B (5922df6c) ACROSS 6 VIEWPORTS ---
  const viewports = [
    { name: '1920x1080', width: 1920, height: 1080 },
    { name: '1440x900', width: 1440, height: 900 },
    { name: '1280x800', width: 1280, height: 800 },
    { name: '1024x768', width: 1024, height: 768 },
    { name: '768x1024', width: 768, height: 1024 },
    { name: '390x844', width: 390, height: 844 },
  ];

  console.log('\n--- Capturing RUN B across 6 viewports ---');
  await cdp.send('Page.navigate', { url: `http://127.0.0.1:${frontendPort}/workspace?runId=5922df6c-0079-4b2c-8ff2-6a50662e67b3&phase=3` });
  await cdp.waitForSelector('[data-testid="phase-3-proposal"]', 20000);
  await ensurePhase3();

  for (const vp of viewports) {
    await cdp.setViewport(vp.width, vp.height);
    await new Promise((r) => setTimeout(r, 600));
    const outPath = path.join(screenshotsDir, `aw05_v02_run_b_${vp.name}.png`);
    await cdp.captureScreenshot(outPath, false);
  }

  // --- 2. CAPTURE RUN 2cda (Frozen Benchmark) ---
  console.log('\n--- Capturing RUN 2cda ---');
  await cdp.send('Page.navigate', { url: `http://127.0.0.1:${frontendPort}/workspace?runId=2cda433c-d82c-4599-8a86-4f531f021dcd&phase=3` });
  await cdp.waitForSelector('[data-testid="phase-3-proposal"]', 20000);
  await ensurePhase3();
  await cdp.setViewport(1920, 1080);
  await new Promise((r) => setTimeout(r, 600));
  await cdp.captureScreenshot(path.join(screenshotsDir, 'aw05_v02_run_2cda_1920x1080.png'), false);

  // --- 3. CAPTURE RUN D4 (Validation Rejection) ---
  console.log('\n--- Capturing RUN D4 ---');
  await cdp.send('Page.navigate', { url: `http://127.0.0.1:${frontendPort}/workspace?runId=e68641cb-f540-406e-b1ee-4acb631b3754&phase=3` });
  await cdp.waitForSelector('[data-testid="phase-3-proposal"]', 20000);
  await ensurePhase3();
  await cdp.setViewport(1920, 1080);
  await new Promise((r) => setTimeout(r, 600));
  await cdp.captureScreenshot(path.join(screenshotsDir, 'aw05_v02_run_d4_1920x1080.png'), false);

  // --- 4. CAPTURE RUN D5 (Validation Rejection) ---
  console.log('\n--- Capturing RUN D5 ---');
  await cdp.send('Page.navigate', { url: `http://127.0.0.1:${frontendPort}/workspace?runId=ef868095-2b6d-401a-9e7e-9d5714bc1141&phase=3` });
  await cdp.waitForSelector('[data-testid="phase-3-proposal"]', 20000);
  await ensurePhase3();
  await cdp.setViewport(1920, 1080);
  await new Promise((r) => setTimeout(r, 600));
  await cdp.captureScreenshot(path.join(screenshotsDir, 'aw05_v02_run_d5_1920x1080.png'), false);

  // --- 5. CAPTURE STANDALONE PROTOTYPE AW_05_V02 ---
  console.log('\n--- Capturing Standalone Prototype AW_05_V02 ---');
  await cdp.send('Page.navigate', { url: 'http://127.0.0.1:8085/index.html' });
  await cdp.waitForSelector('#run', 15000);
  await cdp.setViewport(1920, 1080);

  // Select RUN B in prototype
  await cdp.evaluate(`
    (() => {
      const sel = document.getElementById('run');
      sel.value = '5922df6c-0079-4b2c-8ff2-6a50662e67b3';
      sel.dispatchEvent(new Event('change'));
    })()
  `);
  await new Promise((r) => setTimeout(r, 600));
  await cdp.captureScreenshot(path.join(screenshotsDir, 'aw05_v02_prototype_run_b_1920x1080.png'), false);

  // Select RUN D5 in prototype
  await cdp.evaluate(`
    (() => {
      const sel = document.getElementById('run');
      sel.value = 'ef868095-2b6d-401a-9e7e-9d5714bc1141';
      sel.dispatchEvent(new Event('change'));
    })()
  `);
  await new Promise((r) => setTimeout(r, 600));
  await cdp.captureScreenshot(path.join(screenshotsDir, 'aw05_v02_prototype_run_d5_1920x1080.png'), false);

  // Open audit dialog in prototype
  await cdp.evaluate(`document.getElementById('audit').click()`);
  await new Promise((r) => setTimeout(r, 600));
  await cdp.captureScreenshot(path.join(screenshotsDir, 'aw05_v02_prototype_audit_dialog.png'), false);

  await cdp.close();
  staticServer.close();
  console.log('\n[Verification Success] All screenshots captured successfully.');
}

run().catch((err) => {
  console.error('[FATAL ERROR]', err);
  process.exit(1);
});
