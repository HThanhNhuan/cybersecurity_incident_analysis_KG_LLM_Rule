import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { mount } from '@vue/test-utils';
import { nextTick } from 'vue';
import { createPinia, setActivePinia } from 'pinia';
import router from '@/router';
import CommandPalette from '@/components/layout/CommandPalette.vue';
import AppLayout from '@/layouts/AppLayout.vue';

describe('CommandPalette Component', () => {
  beforeEach(() => {
    setActivePinia(createPinia());
  });

  afterEach(() => {
    document.body.innerHTML = '';
  });

  it('does not render dialog in DOM when isOpen is false', () => {
    const wrapper = mount(CommandPalette, {
      props: { isOpen: false },
      global: { plugins: [router] },
    });

    expect(wrapper.find('.palette-modal').exists()).toBe(false);
  });

  it('renders modal dialog with accessible attributes when isOpen is true', () => {
    const wrapper = mount(CommandPalette, {
      props: { isOpen: true },
      global: {
        plugins: [router],
        stubs: {
          Teleport: true,
        },
      },
    });

    const dialog = wrapper.find('[role="dialog"]');
    expect(dialog.exists()).toBe(true);
    expect(dialog.attributes('aria-modal')).toBe('true');
  });

  it('filters routes when query is entered', async () => {
    const wrapper = mount(CommandPalette, {
      props: { isOpen: true },
      global: {
        plugins: [router],
        stubs: { Teleport: true },
      },
    });

    const input = wrapper.find('input');
    await input.setValue('sigma');

    const items = wrapper.findAll('.palette-item');
    expect(items.length).toBeGreaterThan(0);
    expect(items[0].text()).toContain('Generated Sigma Rules');
  });

  it('emits close event when backdrop is clicked', async () => {
    const wrapper = mount(CommandPalette, {
      props: { isOpen: true },
      global: {
        plugins: [router],
        stubs: { Teleport: true },
      },
    });

    const overlay = wrapper.find('.palette-overlay');
    await overlay.trigger('click');
    expect(wrapper.emitted('close')).toBeTruthy();
  });

  it('emits close event when ESC key is pressed', async () => {
    const wrapper = mount(CommandPalette, {
      props: { isOpen: true },
      global: {
        plugins: [router],
        stubs: { Teleport: true },
      },
    });

    const overlay = wrapper.find('.palette-overlay');
    await overlay.trigger('keydown', { key: 'Escape' });
    expect(wrapper.emitted('close')).toBeTruthy();
  });

  it('auto-focuses command input upon opening and captures previous focus', async () => {
    const triggerBtn = document.createElement('button');
    triggerBtn.id = 'open-trigger';
    document.body.appendChild(triggerBtn);
    triggerBtn.focus();
    expect(document.activeElement).toBe(triggerBtn);

    const wrapper = mount(CommandPalette, {
      props: { isOpen: false },
      attachTo: document.body,
      global: {
        plugins: [router],
        stubs: { Teleport: true },
      },
    });

    await wrapper.setProps({ isOpen: true });
    await nextTick();

    const input = wrapper.find('input').element as HTMLInputElement;
    expect(document.activeElement).toBe(input);

    // Closing restores focus to the trigger button
    await wrapper.setProps({ isOpen: false });
    await nextTick();
    expect(document.activeElement).toBe(triggerBtn);
  });

  it('traps Tab and Shift+Tab focus within modal controls', async () => {
    const wrapper = mount(CommandPalette, {
      props: { isOpen: true },
      attachTo: document.body,
      global: {
        plugins: [router],
        stubs: { Teleport: true },
      },
    });

    await nextTick();

    const input = wrapper.find('input').element as HTMLElement;
    const focusableButtons = wrapper.findAll('button');
    const lastButton = focusableButtons[focusableButtons.length - 1].element as HTMLElement;

    // When focus is at input (first element) and Shift+Tab is pressed, focus wraps to last element
    input.focus();
    expect(document.activeElement).toBe(input);
    input.dispatchEvent(new KeyboardEvent('keydown', { key: 'Tab', shiftKey: true, bubbles: true }));
    expect(document.activeElement).toBe(lastButton);

    // When focus is at last element and Tab is pressed, focus wraps back to input (first element)
    lastButton.focus();
    expect(document.activeElement).toBe(lastButton);
    lastButton.dispatchEvent(new KeyboardEvent('keydown', { key: 'Tab', shiftKey: false, bubbles: true }));
    expect(document.activeElement).toBe(input);
  });
});

describe('AppLayout Command Palette Hotkey Authority', () => {
  const originalFetch = global.fetch;

  beforeEach(() => {
    setActivePinia(createPinia());
    global.fetch = vi.fn().mockResolvedValue({
      ok: true,
      status: 200,
      headers: new Headers({ 'content-type': 'application/json' }),
      json: async () => ({ status: 'healthy', version: '4.0.0' }),
    });
  });

  afterEach(() => {
    global.fetch = originalFetch;
    document.body.innerHTML = '';
  });

  it('opens and toggles Command Palette via Ctrl+K and Cmd+K at AppLayout level', async () => {
    const wrapper = mount(AppLayout, {
      attachTo: document.body,
      global: {
        plugins: [router],
        stubs: {
          RouterView: true,
          Teleport: true,
        },
      },
    });

    expect(wrapper.find('.palette-modal').exists()).toBe(false);

    // Press Ctrl+K to open
    window.dispatchEvent(new KeyboardEvent('keydown', { ctrlKey: true, key: 'k' }));
    await nextTick();
    expect(wrapper.find('.palette-modal').exists()).toBe(true);

    // Press Ctrl+K again to toggle close
    window.dispatchEvent(new KeyboardEvent('keydown', { ctrlKey: true, key: 'k' }));
    await nextTick();
    expect(wrapper.find('.palette-modal').exists()).toBe(false);

    // Press Meta+K (Cmd+K) to open
    window.dispatchEvent(new KeyboardEvent('keydown', { metaKey: true, key: 'k' }));
    await nextTick();
    expect(wrapper.find('.palette-modal').exists()).toBe(true);

    wrapper.unmount();
  });
});
