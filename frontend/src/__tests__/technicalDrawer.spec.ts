import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { mount } from '@vue/test-utils';
import TechnicalDrawer from '@/components/common/TechnicalDrawer.vue';

describe('TechnicalDrawer Component', () => {
  let wrapper: any;

  beforeEach(() => {
    // Clear body state
    document.body.innerHTML = '';
    document.body.style.overflow = '';
  });

  afterEach(() => {
    if (wrapper) {
      wrapper.unmount();
    }
    document.body.innerHTML = '';
    document.body.style.overflow = '';
  });

  it('renders nothing in teleport target when isOpen is false', () => {
    wrapper = mount(TechnicalDrawer, {
      props: {
        isOpen: false,
        title: 'Investigation Details',
      },
    });

    const drawer = document.body.querySelector('.technical-drawer');
    expect(drawer).toBeNull();
  });

  it('renders drawer dialog with role="dialog" and aria-modal="true" when isOpen is true', async () => {
    wrapper = mount(TechnicalDrawer, {
      props: {
        isOpen: true,
        title: 'Investigation Details',
      },
    });

    const drawer = document.body.querySelector('.technical-drawer-panel');
    expect(drawer).not.toBeNull();
    expect(drawer?.getAttribute('role')).toBe('dialog');
    expect(drawer?.getAttribute('aria-modal')).toBe('true');
    expect(document.body.querySelector('#technical-drawer-title')?.textContent).toContain('Investigation Details');
  });

  it('locks body scroll when opened and restores it when closed', async () => {
    wrapper = mount(TechnicalDrawer, {
      props: {
        isOpen: true,
        title: 'Drawer Title',
      },
    });

    expect(document.body.style.overflow).toBe('hidden');

    await wrapper.setProps({ isOpen: false });
    expect(document.body.style.overflow).toBe('');
  });

  it('emits close event when close button is clicked', async () => {
    wrapper = mount(TechnicalDrawer, {
      props: {
        isOpen: true,
        title: 'Drawer Title',
      },
    });

    const closeBtn = document.body.querySelector('.drawer-close-btn') as HTMLButtonElement;
    expect(closeBtn).not.toBeNull();
    closeBtn.click();

    expect(wrapper.emitted('close')).toBeTruthy();
    expect(wrapper.emitted('update:isOpen')?.[0]).toEqual([false]);
  });

  it('emits close event when Escape key is pressed', async () => {
    wrapper = mount(TechnicalDrawer, {
      props: {
        isOpen: true,
        title: 'Drawer Title',
        closeOnEscape: true,
      },
    });

    window.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape' }));
    expect(wrapper.emitted('close')).toBeTruthy();
  });

  it('does not emit close on Escape when closeOnEscape is false', async () => {
    wrapper = mount(TechnicalDrawer, {
      props: {
        isOpen: true,
        title: 'Drawer Title',
        closeOnEscape: false,
      },
    });

    window.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape' }));
    expect(wrapper.emitted('close')).toBeFalsy();
  });

  it('emits close event when clicking on the backdrop scrim', async () => {
    wrapper = mount(TechnicalDrawer, {
      props: {
        isOpen: true,
        title: 'Drawer Title',
        closeOnBackdrop: true,
      },
    });

    const scrim = document.body.querySelector('.drawer-backdrop') as HTMLElement;
    expect(scrim).not.toBeNull();
    scrim.click();

    expect(wrapper.emitted('close')).toBeTruthy();
  });

  it('renders content in default, subtitle, and footer slots', () => {
    wrapper = mount(TechnicalDrawer, {
      props: {
        isOpen: true,
        title: 'Drawer with Slots',
        subtitle: 'Sub-header description',
      },
      slots: {
        default: '<div class="custom-body">Trace payload inspection</div>',
        footer: '<button class="footer-btn">Submit</button>',
      },
    });

    expect(document.body.querySelector('.custom-body')?.textContent).toBe('Trace payload inspection');
    expect(document.body.querySelector('.footer-btn')?.textContent).toBe('Submit');
    expect(document.body.querySelector('.drawer-subtitle')?.textContent).toBe('Sub-header description');
  });

  it('restores focus to previously active element on close', async () => {
    const triggerBtn = document.createElement('button');
    triggerBtn.id = 'trigger-btn';
    document.body.appendChild(triggerBtn);
    triggerBtn.focus();
    expect(document.activeElement).toBe(triggerBtn);

    wrapper = mount(TechnicalDrawer, {
      props: {
        isOpen: true,
        title: 'Focus Restore Test',
      },
    });

    await wrapper.setProps({ isOpen: false });
    expect(document.activeElement).toBe(triggerBtn);
  });

  it('supports responsive width cascading when width prop is omitted', () => {
    wrapper = mount(TechnicalDrawer, {
      props: {
        isOpen: true,
        title: 'Responsive Width Test',
      },
    });

    const panel = document.body.querySelector('.technical-drawer-panel') as HTMLElement;
    expect(panel).not.toBeNull();
    // Verify no inline custom width override is injected, allowing CSS media queries (1440px -> 560px, 1024px/900px -> 480px, 390px -> 100vw)
    expect(panel.style.getPropertyValue('--drawer-custom-width')).toBe('');
  });

  it('applies custom inline width when explicit width prop is provided', () => {
    wrapper = mount(TechnicalDrawer, {
      props: {
        isOpen: true,
        title: 'Explicit Width Test',
        width: 600,
      },
    });

    const panel = document.body.querySelector('.technical-drawer-panel') as HTMLElement;
    expect(panel).not.toBeNull();
    expect(panel.style.getPropertyValue('--drawer-custom-width')).toBe('600px');
  });
});
