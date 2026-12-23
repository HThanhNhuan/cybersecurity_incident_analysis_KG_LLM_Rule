import { describe, it, expect } from 'vitest';
import { mount } from '@vue/test-utils';
import ErrorPanel from '@/components/common/ErrorPanel.vue';
import { ApiError } from '@/api/client';

describe('ErrorPanel Component', () => {
  it('parses and displays canonical ApiError shape', () => {
    const apiError = new ApiError(
      422,
      'Graph validation failed at stage 5',
      'STAGE_EXECUTION_FAILED',
      'graph_fusion',
      'gen-run-99'
    );

    const wrapper = mount(ErrorPanel, {
      props: { error: apiError, title: 'Execution Failure' },
    });

    expect(wrapper.text()).toContain('Execution Failure');
    expect(wrapper.text()).toContain('STAGE_EXECUTION_FAILED');
    expect(wrapper.text()).toContain('Graph validation failed at stage 5');
    expect(wrapper.text()).toContain('graph_fusion');
    expect(wrapper.text()).toContain('gen-run-99');
    expect(wrapper.text()).toContain('422');
  });

  it('renders standard Error instance safely', () => {
    const wrapper = mount(ErrorPanel, {
      props: { error: new Error('Network timed out') },
    });

    expect(wrapper.text()).toContain('CLIENT_ERROR');
    expect(wrapper.text()).toContain('Network timed out');
  });

  it('renders raw string error safely', () => {
    const wrapper = mount(ErrorPanel, {
      props: { error: 'Direct string error message' },
    });

    expect(wrapper.text()).toContain('Direct string error message');
  });

  it('renders retry button and emits retry when retryable is true', async () => {
    const wrapper = mount(ErrorPanel, {
      props: { error: 'Failed request', retryable: true },
    });

    const retryBtn = wrapper.find('button');
    expect(retryBtn.exists()).toBe(true);
    await retryBtn.trigger('click');
    expect(wrapper.emitted('retry')).toBeTruthy();
  });
});

