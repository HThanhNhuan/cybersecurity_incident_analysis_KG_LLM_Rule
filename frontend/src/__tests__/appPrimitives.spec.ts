import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { mount } from '@vue/test-utils';
import AppButton from '@/components/common/AppButton.vue';
import AppDialog from '@/components/common/AppDialog.vue';
import AppTabs, { type TabItem } from '@/components/common/AppTabs.vue';
import { Shield } from 'lucide-vue-next';

describe('AppPrimitives Shared Components', () => {
  describe('AppButton Component', () => {
    it('renders with default variant (primary) and size (md)', () => {
      const wrapper = mount(AppButton, {
        slots: { default: 'Generate Detection' },
      });
      expect(wrapper.classes()).toContain('variant-primary');
      expect(wrapper.classes()).toContain('size-md');
      expect(wrapper.text()).toContain('Generate Detection');
    });

    it('renders all variants correctly: secondary, outline, ghost, danger', () => {
      const variants = ['primary', 'secondary', 'outline', 'ghost', 'danger'] as const;
      for (const v of variants) {
        const wrapper = mount(AppButton, {
          props: { variant: v },
          slots: { default: v },
        });
        expect(wrapper.classes()).toContain(`variant-${v}`);
      }
    });

    it('renders all sizes correctly: sm, md, lg', () => {
      const sizes = ['sm', 'md', 'lg'] as const;
      for (const s of sizes) {
        const wrapper = mount(AppButton, {
          props: { size: s },
          slots: { default: s },
        });
        expect(wrapper.classes()).toContain(`size-${s}`);
      }
    });

    it('handles click event when enabled', async () => {
      const wrapper = mount(AppButton, {
        slots: { default: 'Click Me' },
      });
      await wrapper.trigger('click');
      expect(wrapper.emitted('click')).toBeTruthy();
    });

    it('disables click and shows spinner when loading', async () => {
      const wrapper = mount(AppButton, {
        props: { loading: true, loadingText: 'Analyzing...' },
      });
      expect(wrapper.attributes('disabled')).toBeDefined();
      expect(wrapper.attributes('aria-busy')).toBe('true');
      expect(wrapper.find('.btn-spinner').exists()).toBe(true);
      expect(wrapper.text()).toContain('Analyzing...');

      await wrapper.trigger('click');
      expect(wrapper.emitted('click')).toBeFalsy();
    });

    it('disables click when disabled is true', async () => {
      const wrapper = mount(AppButton, {
        props: { disabled: true },
        slots: { default: 'Disabled Action' },
      });
      expect(wrapper.attributes('disabled')).toBeDefined();
      await wrapper.trigger('click');
      expect(wrapper.emitted('click')).toBeFalsy();
    });

    it('renders icon with icon-left or icon-right position', () => {
      const wrapperLeft = mount(AppButton, {
        props: { icon: Shield, iconPosition: 'left' },
        slots: { default: 'Left Icon' },
      });
      expect(wrapperLeft.find('.icon-left').exists()).toBe(true);

      const wrapperRight = mount(AppButton, {
        props: { icon: Shield, iconPosition: 'right' },
        slots: { default: 'Right Icon' },
      });
      expect(wrapperRight.find('.icon-right').exists()).toBe(true);
    });
  });

  describe('AppDialog Component', () => {
    let wrapper: any;

    beforeEach(() => {
      document.body.innerHTML = '';
      document.body.style.overflow = '';
    });

    afterEach(() => {
      if (wrapper) wrapper.unmount();
      document.body.innerHTML = '';
      document.body.style.overflow = '';
    });

    it('does not render when isOpen is false', () => {
      wrapper = mount(AppDialog, {
        props: { isOpen: false, title: 'Test Modal' },
      });
      expect(document.body.querySelector('.dialog-container')).toBeNull();
    });

    it('renders dialog with accessible attributes when isOpen is true', () => {
      wrapper = mount(AppDialog, {
        props: {
          isOpen: true,
          title: 'Export Sigma Rule',
          description: 'Confirm exporting the verified rule YAML.',
        },
      });

      const dialog = document.body.querySelector('.dialog-container');
      expect(dialog).not.toBeNull();
      expect(dialog?.getAttribute('role')).toBe('dialog');
      expect(dialog?.getAttribute('aria-modal')).toBe('true');
      expect(document.body.querySelector('#dialog-title')?.textContent).toContain('Export Sigma Rule');
      expect(document.body.querySelector('#dialog-desc')?.textContent).toContain('Confirm exporting');
    });

    it('emits close on close button click and Escape key', async () => {
      wrapper = mount(AppDialog, {
        props: { isOpen: true, title: 'Closeable Modal' },
      });

      const closeBtn = document.body.querySelector('.dialog-close-btn') as HTMLButtonElement;
      expect(closeBtn).not.toBeNull();
      closeBtn.click();
      expect(wrapper.emitted('close')).toBeTruthy();

      window.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape' }));
      expect(wrapper.emitted('close')?.length).toBe(2);
    });

    it('locks body scroll when opened and restores on unmount', async () => {
      wrapper = mount(AppDialog, {
        props: { isOpen: true, title: 'Scroll Lock Modal' },
      });
      expect(document.body.style.overflow).toBe('hidden');

      await wrapper.setProps({ isOpen: false });
      expect(document.body.style.overflow).toBe('');
    });
  });

  describe('AppTabs Component', () => {
    const sampleTabs: TabItem[] = [
      { id: 'tab1', label: 'Rule YAML', badge: 'v1' },
      { id: 'tab2', label: 'Test Events', badge: 3 },
      { id: 'tab3', label: 'Disabled Tab', disabled: true },
    ];

    it('renders tab list with role="tablist" and tab buttons with role="tab"', () => {
      const wrapper = mount(AppTabs, {
        props: {
          modelValue: 'tab1',
          tabs: sampleTabs,
        },
      });

      expect(wrapper.find('[role="tablist"]').exists()).toBe(true);
      const tabs = wrapper.findAll('[role="tab"]');
      expect(tabs.length).toBe(3);
      expect(tabs[0].attributes('aria-selected')).toBe('true');
      expect(tabs[1].attributes('aria-selected')).toBe('false');
      expect(tabs[2].attributes('disabled')).toBeDefined();
    });

    it('emits update:modelValue and change on tab click', async () => {
      const wrapper = mount(AppTabs, {
        props: {
          modelValue: 'tab1',
          tabs: sampleTabs,
        },
      });

      const tabs = wrapper.findAll('[role="tab"]');
      await tabs[1].trigger('click');

      expect(wrapper.emitted('update:modelValue')?.[0]).toEqual(['tab2']);
      expect(wrapper.emitted('change')?.[0]).toEqual(['tab2']);
    });

    it('does not select disabled tab on click', async () => {
      const wrapper = mount(AppTabs, {
        props: {
          modelValue: 'tab1',
          tabs: sampleTabs,
        },
      });

      const tabs = wrapper.findAll('[role="tab"]');
      await tabs[2].trigger('click');

      expect(wrapper.emitted('update:modelValue')).toBeFalsy();
    });

    it('navigates enabled tabs with ArrowRight and ArrowLeft keyboard keys', async () => {
      const wrapper = mount(AppTabs, {
        props: {
          modelValue: 'tab1',
          tabs: sampleTabs,
        },
      });

      const tabs = wrapper.findAll('[role="tab"]');
      // Tab 0 -> ArrowRight should go to Tab 1 (Tab 2 is disabled)
      await tabs[0].trigger('keydown', { key: 'ArrowRight' });
      expect(wrapper.emitted('update:modelValue')?.[0]).toEqual(['tab2']);

      // From Tab 1 -> ArrowRight skips disabled Tab 2, cycles back to Tab 0
      await tabs[1].trigger('keydown', { key: 'ArrowRight' });
      expect(wrapper.emitted('update:modelValue')?.[1]).toEqual(['tab1']);
    });

    it('renders active tab panel content with role="tabpanel"', () => {
      const wrapper = mount(AppTabs, {
        props: {
          modelValue: 'tab1',
          tabs: sampleTabs,
        },
        slots: {
          tab1: '<div class="panel-content-1">Rule YAML Content</div>',
          tab2: '<div class="panel-content-2">Test Events Content</div>',
        },
      });

      const panels = wrapper.findAll('[role="tabpanel"]');
      expect(panels.length).toBe(3);
      expect(wrapper.find('.panel-content-1').exists()).toBe(true);
      expect(wrapper.find('.panel-content-2').exists()).toBe(false);
    });
  });
});
