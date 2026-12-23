import { describe, it, expect } from 'vitest';
import fs from 'node:fs';
import path from 'node:path';

describe('SIGMAGEN — APP-4.4E / E3-B2.3.4 Documentation Consistency & Research Limitations', () => {
  const currentStatusPath = path.resolve(process.cwd(), '../docs/00_project_status/CURRENT_STATUS.md');
  const freezeManifestPath = path.resolve(process.cwd(), '../docs/research/app44d/APP44D_FREEZE_MANIFEST_V2.json');

  it('1. All five research limitations (L1–L5) are explicitly stated in CURRENT_STATUS.md', () => {
    expect(fs.existsSync(currentStatusPath)).toBe(true);
    const doc = fs.readFileSync(currentStatusPath, 'utf8');

    expect(doc).toContain('Research Limitations & Scientific Interpretation');
    expect(doc).toContain('L1 — Small Labeled Benchmark');
    expect(doc).toContain('L2 — Narrow Case Coverage');
    expect(doc).toContain('L3 — Unresolved Leakage Audit');
    expect(doc).toContain('L4 — Incomplete Ablation Artifacts');
    expect(doc).toContain('L5 — MDE Telemetry Lacks Ground Truth');
  });

  it('2. Benchmark size (15 events) and class composition (7 ATTACK, 8 BENIGN) are grounded in frozen evidence', () => {
    const doc = fs.readFileSync(currentStatusPath, 'utf8');
    expect(doc).toMatch(/15 (?:unique |evaluated |controlled |independently labeled )?events/i);
    expect(doc).toContain('7 positive attack procedure controls');
    expect(doc).toContain('8 negative benign background controls');
    expect(doc).toContain('case_01_powershell_encoded');
    expect(doc).toContain('case_02_scheduled_task');
    expect(doc).toContain('case_03_c2_network_connection');
  });

  it('3. Metrics are consistent with authoritative recorded counts, distinguishing Macro from Micro', () => {
    const doc = fs.readFileSync(currentStatusPath, 'utf8');
    expect(doc).toContain('TP = 7');
    expect(doc).toContain('FP = 1');
    expect(doc).toContain('TN = 7');
    expect(doc).toContain('FN = 0');
    // Macro metrics
    expect(doc).toContain('0.8889');
    expect(doc).toContain('0.1111');
    // Micro metrics
    expect(doc).toContain('0.8750');
    expect(doc).toContain('0.1250');
    // Both F1
    expect(doc).toContain('0.9333');
    // Explanation of Macro vs Micro
    expect(doc).toContain('Macro-Averaging');
    expect(doc).toContain('Micro-Pooling');
  });

  it('4. Leakage UNRESOLVED is not promoted to CLEAN', () => {
    const doc = fs.readFileSync(currentStatusPath, 'utf8');
    expect(doc).toContain('leakage_status: UNRESOLVED');
    expect(doc).toContain('all_cases_clean: false');
    expect(doc).toContain('any_unresolved_leakage: true');
    expect(doc).toMatch(/Leakage is not definitively absent/i);
  });

  it('5. A1–A4 do not claim complete executable artifacts', () => {
    const doc = fs.readFileSync(currentStatusPath, 'utf8');
    expect(doc).toContain('ABLATION_ARTIFACT_UNAVAILABLE');
    expect(doc).toMatch(/lack executable ablated rule artifacts on disk/i);
    expect(doc).toContain('deltas are recorded as `null`');
  });

  it('6. MDE unlabeled records are not assigned classification metrics', () => {
    const doc = fs.readFileSync(currentStatusPath, 'utf8');
    expect(doc).toContain('deviceprocessevents.jsonl');
    expect(doc).toContain('5,000 inspected');
    expect(doc).toContain('explicit_ground_truth_labels_found = 0');
    expect(doc).toContain('Office ClickToRun');
    expect(doc).toMatch(/cannot support ground-truth classification metrics/i);
  });

  it('7. Scientific conclusions are restricted to the actual benchmark', () => {
    const doc = fs.readFileSync(currentStatusPath, 'utf8');
    expect(doc).toContain('Unsupported Generalization Claims');
    expect(doc).toMatch(/apply (?:\*\*)?exclusively to the specific controlled labeled benchmark/i);
    expect(doc).toMatch(/does not measure empirical detection effectiveness/i);
  });

  it('8. CURRENT_STATUS no longer contradicts established RULE-1–RULE-5 findings', () => {
    const doc = fs.readFileSync(currentStatusPath, 'utf8');
    // Official thesis title
    expect(doc).toContain('Phân tích sự cố an ninh mạng dựa trên mô hình ngôn ngữ lớn và đồ thị tri thức hỗ trợ sinh luật phát hiện');
    // RULE stages complete
    expect(doc).toContain('Phase RULE-1');
    expect(doc).toContain('Phase RULE-2');
    expect(doc).toContain('Phase RULE-3');
    expect(doc).toContain('Phase RULE-4');
    expect(doc).toContain('Phase RULE-5');
    expect(doc).toContain('APP-4.4D');
    expect(doc).toContain('APP-4.4E');
  });

  it('9. No production deployment readiness is claimed without evidence', () => {
    const doc = fs.readFileSync(currentStatusPath, 'utf8');
    expect(doc).toMatch(/NOT operational in production SOC environments/i);
    expect(doc).toMatch(/must not be presented as proof of operational readiness/i);
  });

  it('10. manifest declares 72 artifacts', () => {
    expect(fs.existsSync(freezeManifestPath)).toBe(true);
    const manifest = JSON.parse(fs.readFileSync(freezeManifestPath, 'utf8'));
    const artifacts = manifest.artifacts || manifest.files;
    expect(artifacts).toHaveLength(72);
  });

  it('11. SPRINT4_RESEARCH_PROVENANCE_AUDIT.md per-case metrics match authoritative frozen snapshot', () => {
    const auditPath = path.resolve(process.cwd(), '../docs/frontend/phase4_sprint4_research_evidence/SPRINT4_RESEARCH_PROVENANCE_AUDIT.md');
    expect(fs.existsSync(auditPath)).toBe(true);
    const content = fs.readFileSync(auditPath, 'utf8');

    // Case 01: 6 events, TP=3, FP=0, TN=3, FN=0, F1=100%, P=100%, R=100%
    expect(content).toContain('case_01_powershell_encoded');
    expect(content).toMatch(/case_01_powershell_encoded[\s\S]*?Evaluated Events = 6\/6, TP = 3, FP = 0, TN = 3, FN = 0/);
    expect(content).toMatch(/case_01_powershell_encoded[\s\S]*?Precision = 100\.0%/);

    // Case 02: 5 events, TP=2, FP=1, TN=2, FN=0, F1=80%, P=66.7%, R=100%
    expect(content).toContain('case_02_scheduled_task');
    expect(content).toMatch(/case_02_scheduled_task[\s\S]*?Evaluated Events = 5\/5, TP = 2, FP = 1, TN = 2, FN = 0/);
    expect(content).toMatch(/case_02_scheduled_task[\s\S]*?Precision = 66\.7%/);
    expect(content).toMatch(/case_02_scheduled_task[\s\S]*?F1 = 80\.0%/);

    // Case 03: 4 events, TP=2, FP=0, TN=2, FN=0, F1=100%, P=100%, R=100%
    expect(content).toContain('case_03_c2_network_connection');
    expect(content).toMatch(/case_03_c2_network_connection[\s\S]*?Evaluated Events = 4\/4, TP = 2, FP = 0, TN = 2, FN = 0/);

    // Aggregate: 15 events, TP=7, FP=1, TN=7, FN=0, Micro P=87.5%, Micro R=100.0%, Micro F1=93.3%
    expect(content).toMatch(/Total Events:\*\*\s+15 \(Evaluated: 15\)/);
    expect(content).toMatch(/TP = 7, FP = 1, TN = 7, FN = 0/);
    expect(content).toMatch(/Micro Precision:\*\*\s+87\.5%/);
    expect(content).toMatch(/Micro Recall:\*\*\s+100\.0%/);
    expect(content).toMatch(/Micro F1-Score:\*\*\s+93\.3%/);
  });
});
