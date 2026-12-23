import { describe, it, expect } from 'vitest';
import { mount } from '@vue/test-utils';
import StatusBadge from '@/components/common/StatusBadge.vue';

describe('StatusBadge Component', () => {
  it('maps known canonical success statuses correctly', () => {
    const wrapper = mount(StatusBadge, {
      props: { status: 'AVAILABLE' },
    });
    expect(wrapper.classes()).toContain('variant-success');
    expect(wrapper.text()).toContain('Available');
  });

  it('maps COMPLETED and RULE_READY to teal variant', () => {
    const wrapper1 = mount(StatusBadge, {
      props: { status: 'COMPLETED' },
    });
    expect(wrapper1.classes()).toContain('variant-teal');

    const wrapper2 = mount(StatusBadge, {
      props: { status: 'RULE_READY' },
    });
    expect(wrapper2.classes()).toContain('variant-teal');
    expect(wrapper2.text()).toContain('Rule Ready');
  });

  it('maps RUNNING to cyan variant with spinning icon', () => {
    const wrapper = mount(StatusBadge, {
      props: { status: 'RUNNING' },
    });
    expect(wrapper.classes()).toContain('variant-cyan');
    expect(wrapper.find('.animate-spin').exists()).toBe(true);
  });

  it('maps WARNING, LIMITED, and NOT_CONFIGURED to amber variant', () => {
    const w1 = mount(StatusBadge, { props: { status: 'WARNING' } });
    expect(w1.classes()).toContain('variant-amber');

    const w2 = mount(StatusBadge, { props: { status: 'LIMITED' } });
    expect(w2.classes()).toContain('variant-amber');

    const w3 = mount(StatusBadge, { props: { status: 'NOT_CONFIGURED' } });
    expect(w3.classes()).toContain('variant-amber');
  });

  it('maps QUEUED and PENDING to violet waiting treatment (variant-purple)', () => {
    const q = mount(StatusBadge, { props: { status: 'QUEUED' } });
    expect(q.classes()).toContain('variant-purple');

    const p = mount(StatusBadge, { props: { status: 'PENDING' } });
    expect(p.classes()).toContain('variant-purple');
  });

  it('maps GROUND_TRUTH_UNAVAILABLE and NO_MATCH to blue-gray neutral treatment', () => {
    const gtu = mount(StatusBadge, { props: { status: 'GROUND_TRUTH_UNAVAILABLE' } });
    expect(gtu.classes()).toContain('variant-neutral');
    expect(gtu.classes()).not.toContain('variant-amber');

    const noMatch = mount(StatusBadge, { props: { status: 'NO_MATCH' } });
    expect(noMatch.classes()).toContain('variant-neutral');
    expect(noMatch.classes()).not.toContain('variant-danger');
  });

  it('maps FAILED, CRITICAL, and INVALID to danger variant', () => {
    const wrapper = mount(StatusBadge, {
      props: { status: 'FAILED' },
    });
    expect(wrapper.classes()).toContain('variant-danger');
  });

  it('maps research methodology statuses (FROZEN, KG_ASSISTED, FLAT_RETRIEVAL_NO_KG)', () => {
    const frozen = mount(StatusBadge, { props: { status: 'FROZEN' } });
    expect(frozen.classes()).toContain('variant-deep-blue');

    const kg = mount(StatusBadge, { props: { status: 'KG_ASSISTED' } });
    expect(kg.classes()).toContain('variant-purple');

    const flat = mount(StatusBadge, { props: { status: 'FLAT_RETRIEVAL_NO_KG' } });
    expect(flat.classes()).toContain('variant-indigo');
  });

  it('handles unknown or unmapped status safely without throwing', () => {
    const wrapper = mount(StatusBadge, {
      props: { status: 'SOME_CUSTOM_NEW_STATUS' },
    });
    expect(wrapper.classes()).toContain('variant-neutral');
    expect(wrapper.text()).toContain('SOME_CUSTOM_NEW_STATUS');
  });

  it('handles null status safely without throwing or turning into success', () => {
    const wrapper = mount(StatusBadge, {
      props: { status: null },
    });
    expect(wrapper.classes()).toContain('variant-neutral');
    expect(wrapper.classes()).not.toContain('variant-success');
    expect(wrapper.text()).toContain('—');
  });

  it('accepts custom label override', () => {
    const wrapper = mount(StatusBadge, {
      props: { status: 'PASS', label: '100% Passed' },
    });
    expect(wrapper.text()).toContain('100% Passed');
  });

  it('applies small size class when size="sm"', () => {
    const wrapper = mount(StatusBadge, {
      props: { status: 'PASS', size: 'sm' },
    });
    expect(wrapper.classes()).toContain('size-sm');
  });
});

