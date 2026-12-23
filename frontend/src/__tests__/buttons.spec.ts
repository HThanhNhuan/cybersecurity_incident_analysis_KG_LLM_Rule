import { describe, it, expect } from 'vitest';
import { mount } from '@vue/test-utils';
import { Activity } from 'lucide-vue-next';
import PrimaryButton from '@/components/common/PrimaryButton.vue';
import SecondaryButton from '@/components/common/SecondaryButton.vue';
import IconButton from '@/components/common/IconButton.vue';

describe('Button Components', () => {
  describe('PrimaryButton', () => {
    it('renders slot content and emits click', async () => {
      const wrapper = mount(PrimaryButton, {
        slots: { default: 'Run Pipeline' },
      });
      expect(wrapper.text()).toContain('Run Pipeline');

      await wrapper.trigger('click');
      expect(wrapper.emitted('click')).toBeTruthy();
    });

    it('shows loading spinner and disables click when loading is true', async () => {
      const wrapper = mount(PrimaryButton, {
        props: { loading: true, loadingText: 'Generating Rule...' },
        slots: { default: 'Run Pipeline' },
      });

      expect(wrapper.find('.animate-spin').exists()).toBe(true);
      expect(wrapper.attributes('disabled')).toBeDefined();

      await wrapper.trigger('click');
      expect(wrapper.emitted('click')).toBeFalsy();
    });

    it('does not emit click when disabled is true', async () => {
      const wrapper = mount(PrimaryButton, {
        props: { disabled: true },
        slots: { default: 'Run Pipeline' },
      });

      await wrapper.trigger('click');
      expect(wrapper.emitted('click')).toBeFalsy();
    });
  });

  describe('SecondaryButton', () => {
    it('renders secondary button and handles click', async () => {
      const wrapper = mount(SecondaryButton, {
        slots: { default: 'Cancel' },
      });
      expect(wrapper.classes()).toContain('secondary-btn');
      await wrapper.trigger('click');
      expect(wrapper.emitted('click')).toBeTruthy();
    });
  });

  describe('IconButton', () => {
    it('requires aria-label for accessibility and renders icon', () => {
      const wrapper = mount(IconButton, {
        props: { ariaLabel: 'Refresh Activity Feed', icon: Activity },
      });

      expect(wrapper.attributes('aria-label')).toBe('Refresh Activity Feed');
      expect(wrapper.attributes('title')).toBe('Refresh Activity Feed');
      expect(wrapper.find('.icon-element').exists()).toBe(true);
    });

    it('disables click when disabled is true', async () => {
      const wrapper = mount(IconButton, {
        props: { ariaLabel: 'Disabled Icon', icon: Activity, disabled: true },
      });

      await wrapper.trigger('click');
      expect(wrapper.emitted('click')).toBeFalsy();
    });
  });
});

