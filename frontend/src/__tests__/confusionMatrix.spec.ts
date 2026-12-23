import { describe, it, expect } from 'vitest';
import { mount } from '@vue/test-utils';
import ConfusionMatrix from '@/components/evaluation/ConfusionMatrix.vue';

describe('ConfusionMatrix Component', () => {
  it('suppresses matrix and shows GROUND_TRUTH_UNAVAILABLE state when groundTruthAvailable is false', () => {
    const wrapper = mount(ConfusionMatrix, {
      props: {
        tp: 10,
        fp: 2,
        tn: 100,
        fn: 1,
        groundTruthAvailable: false,
      },
    });

    expect(wrapper.text()).toContain('Ground Truth Unavailable');
    expect(wrapper.find('.matrix-cells-grid').exists()).toBe(false);
  });

  it('renders 2x2 matrix with actual and predicted axis labels when groundTruthAvailable is true', () => {
    const wrapper = mount(ConfusionMatrix, {
      props: {
        tp: 12,
        fp: 3,
        tn: 85,
        fn: 0,
        groundTruthAvailable: true,
      },
    });

    expect(wrapper.find('.matrix-cells-grid').exists()).toBe(true);
    expect(wrapper.text()).toContain('PREDICTED BY SIGMA RULE');
    expect(wrapper.text()).toContain('ACTUAL (GROUND TRUTH)');

    // Cell values
    expect(wrapper.find('.cell-tp .cell-value').text()).toBe('12');
    expect(wrapper.find('.cell-fp .cell-value').text()).toBe('3');
    expect(wrapper.find('.cell-tn .cell-value').text()).toBe('85');
    expect(wrapper.find('.cell-fn .cell-value').text()).toBe('0'); // 0 must NOT become —
    expect(wrapper.text()).toContain('100 events');
  });

  it('respects Scientific Null Rule: does not silently convert null values to 0', () => {
    const wrapper = mount(ConfusionMatrix, {
      props: {
        tp: 10,
        fp: null,
        tn: 80,
        fn: 2,
        groundTruthAvailable: true,
      },
    });

    expect(wrapper.find('.cell-tp .cell-value').text()).toBe('10');
    expect(wrapper.find('.cell-fp .cell-value').text()).toBe('—');
    expect(wrapper.find('.cell-fp .cell-value').text()).not.toBe('0');
  });
});

