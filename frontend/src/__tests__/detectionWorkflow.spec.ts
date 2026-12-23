import { describe, it, expect } from 'vitest';
import { mount } from '@vue/test-utils';
import DetectionWorkflow from '@/components/dashboard/DetectionWorkflow.vue';

describe('DetectionWorkflow Component', () => {
  it('renders the section with accessible heading and eyebrow', () => {
    const wrapper = mount(DetectionWorkflow);
    expect(wrapper.find('[data-testid="detection-workflow-section"]').exists()).toBe(true);
    expect(wrapper.text()).toContain('Detection Engineering Workflow');
    expect(wrapper.text()).toContain('Conceptual Detection Engineering Workflow');
    expect(wrapper.text()).toContain('5 Conceptual Functional Groups');
  });

  it('renders exactly 5 functional workflow nodes with correct canonical stage groupings', () => {
    const wrapper = mount(DetectionWorkflow);
    const nodes = wrapper.findAll('.workflow-node-item');
    expect(nodes).toHaveLength(5);

    // Group 1: Stages 1-2
    expect(nodes[0].text()).toContain('01');
    expect(nodes[0].text()).toContain('CTI Ticket Ingestion');
    expect(nodes[0].text()).toContain('Stages 1–2');

    // Group 2: Stages 3-5
    expect(nodes[1].text()).toContain('02');
    expect(nodes[1].text()).toContain('Enrichment & Retrieval');
    expect(nodes[1].text()).toContain('Stages 3–5');

    // Group 3: Stages 6-7
    expect(nodes[2].text()).toContain('03');
    expect(nodes[2].text()).toContain('Knowledge Fusion');
    expect(nodes[2].text()).toContain('Stages 6–7');
    expect(nodes[2].text()).toContain('where applicable'); // Scientific guardrail for No-KG

    // Group 4: Stages 8-9
    expect(nodes[3].text()).toContain('04');
    expect(nodes[3].text()).toContain('Detection Specification');
    expect(nodes[3].text()).toContain('Stages 8–9');
    expect(nodes[3].text()).toContain('LLM-assisted spec drafting');
    expect(nodes[3].text()).toContain('Specification verification gate');

    // Group 5: Stages 10-12
    expect(nodes[4].text()).toContain('05');
    expect(nodes[4].text()).toContain('Sigma Rule Validation');
    expect(nodes[4].text()).toContain('Stages 10–12');
  });

  it('renders the zigzag SVG path connecting the nodes', () => {
    const wrapper = mount(DetectionWorkflow);
    const svg = wrapper.find('.workflow-zigzag-svg');
    expect(svg.exists()).toBe(true);
    expect(svg.find('path').exists()).toBe(true);
  });

  it('displays the non-execution architectural disclaimer note', () => {
    const wrapper = mount(DetectionWorkflow);
    const note = wrapper.find('.workflow-footer-note');
    expect(note.exists()).toBe(true);
    expect(note.text()).toContain('Architecture overview');
    expect(note.text()).toContain('12-stage pipeline');
  });
});
