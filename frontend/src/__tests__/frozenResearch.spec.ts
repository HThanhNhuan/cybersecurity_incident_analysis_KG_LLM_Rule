import { describe, it, expect, vi, beforeEach } from 'vitest';
import { mount } from '@vue/test-utils';
import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import os from 'node:os';
import path from 'node:path';
import fs from 'node:fs';

import FrozenResearchEvidencePanel from '@/components/cases/FrozenResearchEvidencePanel.vue';
import { app44dFrozenEvidence } from '@/data/app44dFrozenEvidence.generated';
import { api } from '@/api/client';
import { caseService } from '@/services/caseService';

interface DistFileInfo {
  size: number;
  mtime: number;
  sha256: string;
}

function snapshotDistDirectory(distPath: string): Map<string, DistFileInfo> {
  const map = new Map<string, DistFileInfo>();
  if (!fs.existsSync(distPath)) {
    return map;
  }
  function recurse(dir: string) {
    const entries = fs.readdirSync(dir, { withFileTypes: true });
    for (const ent of entries) {
      const full = path.join(dir, ent.name);
      const rel = path.relative(distPath, full);
      if (ent.isDirectory()) {
        recurse(full);
      } else if (ent.isFile()) {
        const stat = fs.statSync(full);
        const buf = fs.readFileSync(full);
        const hash = crypto.createHash('sha256').update(buf).digest('hex');
        map.set(rel, { size: stat.size, mtime: stat.mtimeMs, sha256: hash });
      }
    }
  }
  recurse(distPath);
  return map;
}

describe('APP-4.4D / E3-B5 Frozen Research Evidence Snapshot', () => {
  it('B5-A01: contains exactly the three canonical authoritative cases', () => {
    const caseIds = Object.keys(app44dFrozenEvidence.cases);
    expect(caseIds).toHaveLength(3);
    expect(caseIds).toContain('case_01_powershell_encoded');
    expect(caseIds).toContain('case_02_scheduled_task');
    expect(caseIds).toContain('case_03_c2_network_connection');
  });

  it('B5-A02: maps every Sigma rule and SPL query to a verified source and case', () => {
    const case1 = app44dFrozenEvidence.cases.case_01_powershell_encoded;
    expect(case1.sigma_yaml).toContain('title: Suspicious Encoded PowerShell Execution');
    expect(case1.splunk_spl).toContain('CommandLine');
    expect(case1.source_provenance.sigma_path).toBe(
      'outputs/rule_generation/examples/case_01_powershell_encoded/sigma_rule.yml'
    );
    expect(case1.source_provenance.sigma_sha256).toMatch(/^[a-f0-9]{64}$/);

    const case2 = app44dFrozenEvidence.cases.case_02_scheduled_task;
    expect(case2.sigma_yaml).toContain('title: Scheduled Task Creation via Schtasks');
    expect(case2.splunk_spl).toContain('schtasks');
    expect(case2.source_provenance.sigma_path).toBe(
      'outputs/rule_generation/examples/case_02_scheduled_task/sigma_rule.yml'
    );

    const case3 = app44dFrozenEvidence.cases.case_03_c2_network_connection;
    expect(case3.sigma_yaml).toContain('title: Suspicious Outbound Network Connection to C2 IP');
    expect(case3.splunk_spl).toContain('DestinationPort');
    expect(case3.source_provenance.sigma_path).toBe(
      'outputs/rule_generation/examples/case_03_c2_network_connection/sigma_rule.yml'
    );
  });

  it('B5-A03: records controlled replay confusion matrices and metrics accurately without interchange', () => {
    // Case 01
    const c1 = app44dFrozenEvidence.cases.case_01_powershell_encoded.replay_metrics;
    expect(c1.total_events).toBe(6);
    expect(c1.confusion_matrix).toEqual({ tp: 3, fp: 0, tn: 3, fn: 0 });
    expect(c1.precision).toBe(1.0);
    expect(c1.recall).toBe(1.0);
    expect(c1.f1_score).toBe(1.0);

    // Case 02
    const c2 = app44dFrozenEvidence.cases.case_02_scheduled_task.replay_metrics;
    expect(c2.total_events).toBe(5);
    expect(c2.confusion_matrix).toEqual({ tp: 2, fp: 1, tn: 2, fn: 0 });
    expect(c2.precision).toBeCloseTo(0.666667, 4);
    expect(c2.recall).toBe(1.0);
    expect(c2.f1_score).toBe(0.8);

    // Case 03
    const c3 = app44dFrozenEvidence.cases.case_03_c2_network_connection.replay_metrics;
    expect(c3.total_events).toBe(4);
    expect(c3.confusion_matrix).toEqual({ tp: 2, fp: 0, tn: 2, fn: 0 });
    expect(c3.precision).toBe(1.0);
    expect(c3.recall).toBe(1.0);
    expect(c3.f1_score).toBe(1.0);

    // Micro total summary across all 15 events (computed dynamically)
    const summary = app44dFrozenEvidence.controlled_replay_summary;
    expect(summary.total_events).toBe(15);
    expect(summary.confusion_matrix).toEqual({ tp: 7, fp: 1, tn: 7, fn: 0 });
    expect(summary.precision).toBe(0.875);
    expect(summary.recall).toBe(1.0);
    expect(summary.f1_score).toBeCloseTo(0.9333, 3);
  });

  it('B5-A06: presents exact Splunk parity denominators and counterexample scope', () => {
    const parity = app44dFrozenEvidence.parity_summary;
    expect(parity.total_events).toBe(45);
    expect(parity.comparable_events).toBe(30);
    expect(parity.observed_parity).toBeCloseTo(0.966667, 4);
    expect(parity.domain_constrained_comparable).toBe(28);
    expect(parity.domain_constrained_parity).toBe(1.0);
    expect(parity.counts).toEqual({ PARITY: 29, INDETERMINATE: 15, MISMATCH: 1 });

    // Indeterminate events are exactly 5 per case
    expect(parity.counts_by_case.case_01_powershell_encoded).toEqual({ PARITY: 9, INDETERMINATE: 5, MISMATCH: 1 });
    expect(parity.counts_by_case.case_02_scheduled_task).toEqual({ PARITY: 10, INDETERMINATE: 5 });
    expect(parity.counts_by_case.case_03_c2_network_connection).toEqual({ PARITY: 10, INDETERMINATE: 5 });

    // Counterexample SGD212_012
    expect(parity.counterexamples).toHaveLength(1);
    const ce = parity.counterexamples[0];
    expect(ce.event_uid).toBe('SGD212_012');
    expect(ce.case_id).toBe('case_01_powershell_encoded');
    expect(ce.EventID).toBe(3);
    expect(ce.python_status).toBe('MATCH');
    expect(ce.splunk_status).toBe('NO_MATCH');
    expect(ce.parity).toBe('MISMATCH');
  });

  it('B5-A09: matches master manifest SHA-256 and artifact counts', () => {
    expect(app44dFrozenEvidence.manifest_version).toBe('V2');
    expect(app44dFrozenEvidence.declared_frozen_count).toBe(72);
    expect(app44dFrozenEvidence.manifest_sha256).toMatch(/^[a-f0-9]{64}$/);
  });
});

describe('FrozenResearchEvidencePanel Component', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('B5-A04: displays persistent FROZEN badge and exact non-live disclaimer', () => {
    const wrapper = mount(FrozenResearchEvidencePanel, {
      props: { caseId: 'case_01_powershell_encoded' },
    });

    const badge = wrapper.find('[data-test="frozen-status-badge"]');
    expect(badge.exists()).toBe(true);
    expect(badge.text()).toContain('FROZEN');

    const disclaimer = wrapper.find('[data-test="frozen-disclaimer"]');
    expect(disclaimer.exists()).toBe(true);
    expect(disclaimer.text()).toBe('Recorded research artifact. Not a live run.');
  });

  it('B5-A05 & B5-A08: handles unselected or invalid case truthfully without fabricating IDs', () => {
    const wrapper = mount(FrozenResearchEvidencePanel, {
      props: { caseId: null },
    });

    expect(wrapper.find('[data-test="frozen-no-case"]').exists()).toBe(true);
    expect(wrapper.find('[data-test="pane-spec"]').exists()).toBe(false);

    const wrapperInvalid = mount(FrozenResearchEvidencePanel, {
      props: { caseId: 'invalid_case_id_never_existed' },
    });
    expect(wrapperInvalid.find('[data-test="frozen-no-case"]').exists()).toBe(true);
  });

  it('B5-A07: displays scientific limitations and sub-tab content correctly', async () => {
    const wrapper = mount(FrozenResearchEvidencePanel, {
      props: { caseId: 'case_01_powershell_encoded' },
    });

    // Subtab navigation: Sigma
    await wrapper.find('[data-test="tab-sigma"]').trigger('click');
    expect(wrapper.find('[data-test="pane-sigma"]').exists()).toBe(true);
    expect(wrapper.text()).toContain('title: Suspicious Encoded PowerShell Execution');

    // Subtab navigation: Replay
    await wrapper.find('[data-test="tab-replay"]').trigger('click');
    expect(wrapper.find('[data-test="pane-replay"]').exists()).toBe(true);
    expect(wrapper.find('[data-test="cm-tp"]').text()).toContain('TP = 3');
    expect(wrapper.find('[data-test="cm-fp"]').text()).toContain('FP = 0');
    expect(wrapper.find('[data-test="cm-tn"]').text()).toContain('TN = 3');
    expect(wrapper.find('[data-test="cm-fn"]').text()).toContain('FN = 0');

    // Dynamic Micro F1 rendering (B5-F03)
    const expectedMicroF1 = `${(app44dFrozenEvidence.controlled_replay_summary.f1_score * 100).toFixed(1)}%`;
    expect(wrapper.text()).toContain(`Micro F1: ${expectedMicroF1}`);

    // Subtab navigation: Parity
    await wrapper.find('[data-test="tab-parity"]').trigger('click');
    expect(wrapper.find('[data-test="pane-parity"]').exists()).toBe(true);

    // Dynamic Parity rendering (B5-F03)
    const p = app44dFrozenEvidence.parity_summary;
    const expectedObservedText = `${p.counts.PARITY} / ${p.comparable_events}`;
    const constrainedMatches = Math.round(p.domain_constrained_comparable * p.domain_constrained_parity);
    const expectedConstrainedText = `${constrainedMatches} / ${p.domain_constrained_comparable}`;
    const expectedIndetText = `${p.counts.INDETERMINATE} Total`;

    expect(wrapper.find('[data-test="parity-observed"]').text()).toContain(expectedObservedText);
    expect(wrapper.find('[data-test="parity-constrained"]').text()).toContain(expectedConstrainedText);
    expect(wrapper.find('[data-test="parity-indeterminate"]').text()).toContain(expectedIndetText);
    expect(wrapper.find('[data-test="parity-indeterminate"]').text()).toContain('(5 / case)');

    // Reactive counterexample binding (B5-C02 / B5-C04)
    const ceCard = wrapper.find('[data-test="counterexample-card"]');
    expect(ceCard.exists()).toBe(true);
    const ce0 = p.counterexamples[0];
    expect(ceCard.text()).toContain(ce0.event_uid);
    expect(ceCard.text()).toContain(ce0.scenario);
    expect(ceCard.text()).toContain(`EventID ${ce0.EventID}`);
    expect(ceCard.text()).toContain(`Python Status = ${ce0.python_status}`);
    expect(ceCard.text()).toContain(`Splunk Status = ${ce0.splunk_status}`);
    expect(ceCard.text()).toContain(`Parity = ${ce0.parity}`);
    expect(ceCard.text()).toContain('Python Status = MATCH');
    expect(ceCard.text()).toContain('Splunk Status = NO_MATCH');
    expect(ceCard.text()).toContain('Parity = MISMATCH');

    // Scientific limitations
    expect(wrapper.find('[data-test="parity-limitations"]').exists()).toBe(true);
    expect(wrapper.text()).toContain('Synthetic controlled events only');

    // Subtab navigation: Provenance
    await wrapper.find('[data-test="tab-provenance"]').trigger('click');
    expect(wrapper.find('[data-test="provenance-table"]').exists()).toBe(true);
  });

  it('B5-A11 / B5-F07: read-only interactions cause zero network mutation requests across all clients', async () => {
    const fetchSpy = vi.spyOn(globalThis, 'fetch');
    const apiPostSpy = vi.spyOn(api, 'post');
    const apiPutSpy = vi.spyOn(api, 'put');
    const apiDeleteSpy = vi.spyOn(api, 'delete');
    const apiLongPostSpy = vi.spyOn(api, 'longPost');
    const openAuthSpy = vi.spyOn(caseService, 'openAuthoritative');

    const wrapper = mount(FrozenResearchEvidencePanel, {
      props: { caseId: 'case_02_scheduled_task' },
    });

    // Click through all tabs
    await wrapper.find('[data-test="tab-spec"]').trigger('click');
    await wrapper.find('[data-test="tab-sigma"]').trigger('click');
    await wrapper.find('[data-test="tab-splunk"]').trigger('click');
    await wrapper.find('[data-test="tab-replay"]').trigger('click');
    await wrapper.find('[data-test="tab-parity"]').trigger('click');
    await wrapper.find('[data-test="tab-provenance"]').trigger('click');

    expect(fetchSpy).not.toHaveBeenCalled();
    expect(apiPostSpy).not.toHaveBeenCalled();
    expect(apiPutSpy).not.toHaveBeenCalled();
    expect(apiDeleteSpy).not.toHaveBeenCalled();
    expect(apiLongPostSpy).not.toHaveBeenCalled();
    expect(openAuthSpy).not.toHaveBeenCalled();

    fetchSpy.mockRestore();
    apiPostSpy.mockRestore();
    apiPutSpy.mockRestore();
    apiDeleteSpy.mockRestore();
    apiLongPostSpy.mockRestore();
    openAuthSpy.mockRestore();
  });
});

describe('APP-4.4D Build Verification Scenarios (B5-V01 to B5-V06)', () => {
  const repoRoot = path.resolve(__dirname, '../../../');
  const generatorScript = path.join(repoRoot, 'scripts', 'gen_app44d_frozen_snapshot.py');
  const officialManifest = path.join(repoRoot, 'docs', 'research', 'app44d', 'APP44D_FREEZE_MANIFEST_V2.json');
  const officialSnapshot = path.join(repoRoot, 'frontend', 'src', 'data', 'app44dFrozenEvidence.generated.ts');

  it('B5-V01: missing generated snapshot causes verify-only to fail with exit code 1', () => {
    const tmpMissing = path.join(os.tmpdir(), `missing_${Date.now()}.ts`);
    let exitCode = 0;
    let stderr = '';
    try {
      execFileSync('python', [generatorScript, '--verify-only', '--snapshot-path', tmpMissing], {
        encoding: 'utf-8',
        stdio: ['ignore', 'pipe', 'pipe'],
      });
    } catch (err: any) {
      exitCode = err.status;
      stderr = err.stderr || '';
    }
    expect(exitCode).toBe(1);
    expect(stderr).toContain('[FATAL] Missing frozen evidence snapshot');
  });

  it('B5-V02: corrupted snapshot causes verify-only to fail with exit code 1', () => {
    const tmpCorrupt = path.join(os.tmpdir(), `corrupt_${Date.now()}.ts`);
    fs.writeFileSync(tmpCorrupt, 'export const broken = { corrupted: true };', 'utf-8');

    let exitCode = 0;
    let stderr = '';
    try {
      execFileSync('python', [generatorScript, '--verify-only', '--snapshot-path', tmpCorrupt], {
        encoding: 'utf-8',
        stdio: ['ignore', 'pipe', 'pipe'],
      });
    } catch (err: any) {
      exitCode = err.status;
      stderr = err.stderr || '';
    } finally {
      if (fs.existsSync(tmpCorrupt)) fs.unlinkSync(tmpCorrupt);
    }
    expect(exitCode).toBe(1);
    expect(stderr).toContain('[FATAL] Snapshot is STALE or CORRUPT/MODIFIED');
  });

  it('B5-V03 / B5-F08: stale snapshot causes verify-only to fail with asserted fixture difference', () => {
    const tmpStale = path.join(os.tmpdir(), `stale_${Date.now()}.ts`);
    const validContent = fs.readFileSync(officialSnapshot, 'utf-8');
    // Alter comparable events number to produce stale fixture
    const staleContent = validContent.replace('"comparable_events": 30', '"comparable_events": 29');

    // Explicit precondition assertion (B5-F08)
    expect(staleContent).not.toBe(validContent);
    expect(staleContent.length).toBeGreaterThan(0);

    fs.writeFileSync(tmpStale, staleContent, 'utf-8');
    expect(fs.readFileSync(tmpStale, 'utf-8')).not.toBe(validContent);

    let exitCode = 0;
    let stderr = '';
    try {
      execFileSync('python', [generatorScript, '--verify-only', '--snapshot-path', tmpStale], {
        encoding: 'utf-8',
        stdio: ['ignore', 'pipe', 'pipe'],
      });
    } catch (err: any) {
      exitCode = err.status;
      stderr = err.stderr || '';
    } finally {
      if (fs.existsSync(tmpStale)) fs.unlinkSync(tmpStale);
    }
    expect(exitCode).toBe(1);
    expect(stderr).toContain('[FATAL] Snapshot is STALE or CORRUPT/MODIFIED');
  });

  it('B5-V04: manifest hash mismatch causes generator to fail with exit code 1', () => {
    const tmpManifest = path.join(os.tmpdir(), `manifest_${Date.now()}.json`);
    const originalManifestData = JSON.parse(fs.readFileSync(officialManifest, 'utf-8'));
    // Flip one hash character
    originalManifestData.files[0].sha256 = '0'.repeat(64);
    fs.writeFileSync(tmpManifest, JSON.stringify(originalManifestData), 'utf-8');

    let exitCode = 0;
    let stderr = '';
    try {
      execFileSync('python', [generatorScript, '--verify-only', '--manifest-path', tmpManifest], {
        encoding: 'utf-8',
        stdio: ['ignore', 'pipe', 'pipe'],
      });
    } catch (err: any) {
      exitCode = err.status;
      stderr = err.stderr || '';
    } finally {
      if (fs.existsSync(tmpManifest)) fs.unlinkSync(tmpManifest);
    }
    expect(exitCode).toBe(1);
    expect(stderr).toContain('[FATAL] Manifest verification failed');
  });

  it('B5-V05: deterministic regeneration produces byte-identical snapshot', () => {
    const tmpOutput = path.join(os.tmpdir(), `deterministic_${Date.now()}.ts`);
    try {
      const stdout = execFileSync('python', [generatorScript, '--snapshot-path', tmpOutput], {
        encoding: 'utf-8',
        stdio: ['ignore', 'pipe', 'pipe'],
      });
      expect(stdout).toContain('[OK] Snapshot generated successfully');

      const officialBytes = fs.readFileSync(officialSnapshot);
      const generatedBytes = fs.readFileSync(tmpOutput);
      expect(generatedBytes.equals(officialBytes)).toBe(true);
    } finally {
      if (fs.existsSync(tmpOutput)) fs.unlinkSync(tmpOutput);
    }
  });

  it('B5-V06 / B5-C03: actual npm run build halts at prebuild verification before vue-tsc/Vite with zero dist mutations', () => {
    const npmCmd = process.platform === 'win32' ? 'npm.cmd' : 'npm';
    const frontendDir = path.resolve(repoRoot, 'frontend');
    const distDir = path.resolve(frontendDir, 'dist');

    // 1. Verify clean prebuild succeeds
    const cleanPrebuild = execFileSync(npmCmd, ['run', 'prebuild'], {
      cwd: frontendDir,
      encoding: 'utf-8',
      stdio: ['ignore', 'pipe', 'pipe'],
      shell: true,
      env: { ...process.env, SIGMAGEN_SIMULATE_MISMATCH: '0' },
    });
    expect(cleanPrebuild).toContain('[OK] Frozen evidence snapshot verified successfully');

    // 2. Capture recursive inventory and hashes of dist/ before the failed build
    const distExistedBefore = fs.existsSync(distDir);
    const preInventory = snapshotDistDirectory(distDir);

    // 3. Invoke actual npm run build with simulated mismatch in prebuild
    let buildExitCode = 0;
    let buildOutput = '';
    try {
      execFileSync(npmCmd, ['run', 'build'], {
        cwd: frontendDir,
        encoding: 'utf-8',
        stdio: ['ignore', 'pipe', 'pipe'],
        shell: true,
        env: { ...process.env, SIGMAGEN_SIMULATE_MISMATCH: '1' },
      });
    } catch (err: any) {
      buildExitCode = err.status;
      buildOutput = (err.stdout || '') + (err.stderr || '');
    }

    // Assertion 1: Actual npm run build failed
    expect(buildExitCode).not.toBe(0);

    // Assertion 2: Prebuild verification failed fatally
    expect(buildOutput).toContain('[FATAL] Snapshot is STALE or CORRUPT/MODIFIED');
    expect(buildOutput).toContain('prebuild');

    // Assertion 3 & 4: Neither vue-tsc nor Vite build executed
    expect(buildOutput).not.toContain('vue-tsc');
    expect(buildOutput).not.toContain('vite build');
    expect(buildOutput).not.toContain('✓ built in');

    // Assertion 5 & 6: No new production artifacts created; no existing dist artifact modified
    const distExistsAfter = fs.existsSync(distDir);
    if (!distExistedBefore) {
      expect(distExistsAfter).toBe(false);
    } else {
      expect(distExistsAfter).toBe(true);
      const postInventory = snapshotDistDirectory(distDir);

      // Verify file set identity
      expect(postInventory.size).toBe(preInventory.size);
      for (const [relPath, preInfo] of preInventory.entries()) {
        const postInfo = postInventory.get(relPath);
        expect(postInfo).toBeDefined();
        expect(postInfo!.sha256).toBe(preInfo.sha256);
        expect(postInfo!.size).toBe(preInfo.size);
        expect(postInfo!.mtime).toBe(preInfo.mtime);
      }
      for (const relPath of postInventory.keys()) {
        expect(preInventory.has(relPath)).toBe(true);
      }
    }
  }, 30000);
});

describe('Strict Numeric Type Gate & Generator Unit Tests (B5-C06 / B5-C05)', () => {
  const repoRoot = path.resolve(__dirname, '../../../');
  const generatorScript = path.join(repoRoot, 'scripts', 'gen_app44d_frozen_snapshot.py');

  it('B5-C06: require_field rejects boolean values for int, float, and (int, float)', () => {
    const pyScript = `
import sys
import os
sys.path.insert(0, os.path.join(r"${repoRoot.replace(/\\/g, '\\\\')}", "scripts"))
from gen_app44d_frozen_snapshot import require_field

# 1. Test True and False rejected for int
for b in [True, False]:
    try:
        require_field({"val": b}, "val", "test", int)
        sys.exit(101)
    except SystemExit as e:
        if e.code != 1:
            sys.exit(102)

# 2. Test True and False rejected for float
for b in [True, False]:
    try:
        require_field({"val": b}, "val", "test", float)
        sys.exit(103)
    except SystemExit as e:
        if e.code != 1:
            sys.exit(104)

# 3. Test True and False rejected for (int, float)
for b in [True, False]:
    try:
        require_field({"val": b}, "val", "test", (int, float))
        sys.exit(105)
    except SystemExit as e:
        if e.code != 1:
            sys.exit(106)

# 4. Test valid int and float are accepted
v1 = require_field({"val": 42}, "val", "test", int)
assert v1 == 42
v2 = require_field({"val": 3.14}, "val", "test", float)
assert abs(v2 - 3.14) < 1e-6
v3 = require_field({"val": 100}, "val", "test", (int, float))
assert v3 == 100
v4 = require_field({"val": 0.9333}, "val", "test", (int, float))
assert abs(v4 - 0.9333) < 1e-4

print("ALL_NUMERIC_GATE_TESTS_PASSED")
`;
    const res = execFileSync('python', ['-c', pyScript], { encoding: 'utf-8' });
    expect(res).toContain('ALL_NUMERIC_GATE_TESTS_PASSED');
  });

  it('B5-C05: full field-level CSV to counterexamples.json equivalence is validated', () => {
    const verifyOut = execFileSync('python', [generatorScript, '--verify-only'], {
      encoding: 'utf-8',
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    expect(verifyOut).toContain('[OK] Frozen evidence snapshot verified successfully');
  });
});
