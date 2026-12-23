import { describe, it, expect } from 'vitest';
import { mount } from '@vue/test-utils';
import MetricCard from '@/components/common/MetricCard.vue';

describe('MetricCard Component', () => {
  it('renders label and string value', () => {
    const wrapper = mount(MetricCard, {
      props: { label: 'Generated Rules', value: '42' },
    });
    expect(wrapper.text()).toContain('Generated Rules');
    expect(wrapper.text()).toContain('42');
  });

  it('renders 0 as legitimate zero and not as — (Scientific Null Rule)', () => {
    const wrapper = mount(MetricCard, {
      props: { label: 'Execution Errors', value: 0 },
    });
    expect(wrapper.text()).toContain('0');
    expect(wrapper.text()).not.toContain('—');
  });

  it('renders — when value is null or undefined', () => {
    const wrapper1 = mount(MetricCard, {
      props: { label: 'Latency', value: null },
    });
    expect(wrapper1.find('.metric-value').text()).toBe('—');

    const wrapper2 = mount(MetricCard, {
      props: { label: 'Latency', value: undefined },
    });
    expect(wrapper2.find('.metric-value').text()).toBe('—');
  });

  it('renders status badge when status prop is provided', () => {
    const wrapper = mount(MetricCard, {
      props: { label: 'Service State', value: 'UP', status: 'AVAILABLE' },
    });
    expect(wrapper.find('.status-badge').exists()).toBe(true);
  });

  it('renders helper text when provided', () => {
    const wrapper = mount(MetricCard, {
      props: { label: 'Total Ingested', value: 10, helper: 'Across all sources' },
    });
    expect(wrapper.text()).toContain('Across all sources');
  });

  it('renders loading skeleton when loading prop is true', () => {
    const wrapper = mount(MetricCard, {
      props: { label: 'Telemetry Count', value: 100, loading: true },
    });
    expect(wrapper.find('.skeleton-wrapper').exists()).toBe(true);
  });
});

