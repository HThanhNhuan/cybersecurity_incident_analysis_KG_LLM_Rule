import { describe, it, expect } from 'vitest';
import { mount } from '@vue/test-utils';
import EvidenceBadge, { type EvidenceCategory } from '@/components/research/EvidenceBadge.vue';
import KGEdgeTable from '@/components/research/KGEdgeTable.vue';
import AblationTable from '@/components/research/AblationTable.vue';

describe('Research Presentation Components', () => {
  describe('EvidenceBadge', () => {
    it('maps canonical research categories with distinctive styling', () => {
      const canonical = mount(EvidenceBadge, {
        props: { category: 'CANONICAL_CASE_METADATA' },
      });
      expect(canonical.classes()).toContain('cat-canonical');
      expect(canonical.text()).toContain('Canonical Case Metadata');

      const artifact = mount(EvidenceBadge, {
        props: { category: 'MATERIALIZED_ARTIFACT' },
      });
      expect(artifact.classes()).toContain('cat-artifact');

      const runtime = mount(EvidenceBadge, {
        props: { category: 'VERIFIED_RUNTIME_BEHAVIOR' },
      });
      expect(runtime.classes()).toContain('cat-runtime');

      const design = mount(EvidenceBadge, {
        props: { category: 'DESIGN_LEVEL_EXAMPLE' },
      });
      expect(design.classes()).toContain('cat-design');
    });

    it('renders category badge without unsupported confidence score', () => {
      const wrapper = mount(EvidenceBadge, {
        props: { category: 'MATERIALIZED_ARTIFACT' },
      });
      expect(wrapper.text()).toBe('Materialized Artifact');
      expect(wrapper.find('.badge-confidence').exists()).toBe(false);
    });

    it('strictly accepts only the 4 canonical EvidenceCategory union types', () => {
      const canonicalCategories: EvidenceCategory[] = [
        'CANONICAL_CASE_METADATA',
        'MATERIALIZED_ARTIFACT',
        'VERIFIED_RUNTIME_BEHAVIOR',
        'DESIGN_LEVEL_EXAMPLE',
      ];

      for (const cat of canonicalCategories) {
        const wrapper = mount(EvidenceBadge, {
          props: { category: cat },
        });
        expect(wrapper.exists()).toBe(true);
        expect(wrapper.classes()).not.toContain('cat-unknown');
      }
    });
  });

  describe('KGEdgeTable', () => {
    it('renders traversed KG edges with source, relation, target and weight', () => {
      const edges = [
        {
          source_node: 'process:powershell.exe',
          relation: 'spawns',
          target_node: 'process:cmd.exe',
          weight: 0.85,
        },
      ];

      const wrapper = mount(KGEdgeTable, {
        props: { edges },
      });

      expect(wrapper.text()).toContain('process:powershell.exe');
      expect(wrapper.text()).toContain('spawns');
      expect(wrapper.text()).toContain('process:cmd.exe');
      expect(wrapper.text()).toContain('0.85');
    });

    it('renders empty state when edges array is empty', () => {
      const wrapper = mount(KGEdgeTable, {
        props: { edges: [] },
      });

      expect(wrapper.text()).toContain('No KG edges traversed.');
    });
  });

  describe('AblationTable', () => {
    it('renders supported metrics from exact typed contracts (flatMetrics, kgMetrics, evidenceDifference)', () => {
      const flatMetrics = {
        retrieved_evidence_count: 5,
        kg_candidate_count: 0,
        kg_path_count: 0,
        fusion_supporting_evidence_count: 3,
        spec_verification_status: 'PASS',
        sigma_conformance_status: 'PASS',
      };

      const kgMetrics = {
        retrieved_evidence_count: 8,
        kg_candidate_count: 12,
        kg_path_count: 3,
        fusion_supporting_evidence_count: 7,
        spec_verification_status: 'PASS',
        sigma_conformance_status: 'PASS',
      };

      const evidenceDifference = {
        upstream_retrieval_identical: true,
        delta_kg_candidates: 12,
        delta_kg_paths: 3,
        kg_only_fusion_evidence_count: 4,
      };

      const wrapper = mount(AblationTable, {
        props: {
          flatMetrics,
          kgMetrics,
          evidenceDifference,
          scientificClaimsSupported: ['Claim 1: Multi-hop reasoning succeeds'],
        },
      });

      expect(wrapper.text()).toContain('Retrieved Evidence Count');
      expect(wrapper.text()).toContain('KG Candidate Count');
      expect(wrapper.text()).toContain('IDENTICAL');
      expect(wrapper.text()).toContain('Claim 1: Multi-hop reasoning succeeds');
    });

    it('preserves authoritative zero values and renders null as — (Scientific Null Rule)', () => {
      const flatMetrics = {
        retrieved_evidence_count: 0, // Legitimate zero
        kg_candidate_count: 0, // Legitimate zero
        kg_path_count: null, // Null should be —
        fusion_supporting_evidence_count: null,
        spec_verification_status: null,
        sigma_conformance_status: null,
      };

      const kgMetrics = {
        retrieved_evidence_count: null,
        kg_candidate_count: 10,
        kg_path_count: 2,
        fusion_supporting_evidence_count: null,
        spec_verification_status: null,
        sigma_conformance_status: null,
      };

      const wrapper = mount(AblationTable, {
        props: { flatMetrics, kgMetrics },
      });

      const cells = wrapper.findAll('.td-val');
      // Flat retrieved_evidence_count = 0 -> must render '0', not '—'
      expect(cells[0].text()).toBe('0');
      // KG retrieved_evidence_count = null -> must render '—'
      expect(cells[1].text()).toBe('—');
      // Flat kg_path_count = null -> must render '—', not '0'
      expect(cells[4].text()).toBe('—');
    });

    it('does NOT render a comparison row labeled KG-Only Fusion Evidence Count when given authoritative AblationMetrics', () => {
      const flatMetrics = {
        retrieved_evidence_count: 5,
        kg_candidate_count: 0,
        kg_path_count: 0,
        fusion_supporting_evidence_count: 3,
        unique_evidence_count: 3,
        context_evidence_count: 2,
        attack_technique_coverage: ['T1059.001'],
        spec_verification_status: 'PASS',
        sigma_conformance_status: 'PASS',
        generation_completed_status: 'COMPLETED',
      };

      const kgMetrics = {
        retrieved_evidence_count: 8,
        kg_candidate_count: 12,
        kg_path_count: 3,
        fusion_supporting_evidence_count: 7,
        unique_evidence_count: 6,
        context_evidence_count: 4,
        attack_technique_coverage: ['T1059.001', 'T1027'],
        spec_verification_status: 'PASS',
        sigma_conformance_status: 'PASS',
        generation_completed_status: 'COMPLETED',
      };

      const wrapper = mount(AblationTable, {
        props: {
          flatMetrics,
          kgMetrics,
          evidenceDifference: {
            kg_only_fusion_evidence_count: 4,
          },
        },
      });

      const rowLabels = wrapper.findAll('.dimension-name').map((el) => el.text());
      expect(rowLabels).not.toContain('KG-Only Fusion Evidence Count');
      const rowKeys = wrapper.findAll('.dimension-key').map((el) => el.text());
      expect(rowKeys).not.toContain('kg_only_fusion_evidence_count');
    });

    it('strictly avoids unsupported ML metric rows (Precision, Recall, F1)', () => {
      const wrapper = mount(AblationTable, {
        props: { flatMetrics: null, kgMetrics: null },
      });

      const text = wrapper.text();
      expect(text).not.toContain('Precision');
      expect(text).not.toContain('Recall');
      expect(text).not.toContain('F1 Score');
      expect(text).not.toContain('FPR');
    });
  });
});

