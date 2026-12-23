import { describe, it, expect, vi, beforeEach } from 'vitest';
import { mount } from '@vue/test-utils';
import CodeViewer from '@/components/common/CodeViewer.vue';

describe('CodeViewer Component', () => {
  const sampleYaml = 'title: Suspicious Process\nlogsource:\n  category: process_creation';

  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it('renders read-only code lines with line numbers', () => {
    const wrapper = mount(CodeViewer, {
      props: { content: sampleYaml, language: 'yaml', fileName: 'rule.yml' },
    });

    expect(wrapper.text()).toContain('rule.yml');
    expect(wrapper.text()).toContain('YAML');
    expect(wrapper.text()).toContain('Suspicious Process');
    expect(wrapper.findAll('.line-num').length).toBe(3);
  });

  it('renders empty state when content is null or empty string', () => {
    const wrapper = mount(CodeViewer, {
      props: { content: null },
    });

    expect(wrapper.text()).toContain('No code content available.');
  });

  it('copies code to clipboard when copy button is clicked', async () => {
    const writeTextMock = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, 'clipboard', {
      value: {
        writeText: writeTextMock,
      },
      configurable: true,
      writable: true,
    });

    const wrapper = mount(CodeViewer, {
      props: { content: sampleYaml, copyable: true },
    });

    const copyBtn = wrapper.find('button[aria-label="Copy code to clipboard"]');
    expect(copyBtn.exists()).toBe(true);

    await copyBtn.trigger('click');
    expect(writeTextMock).toHaveBeenCalledWith(sampleYaml);
  });
});
