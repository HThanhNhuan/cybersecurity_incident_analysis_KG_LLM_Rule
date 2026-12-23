import { describe, it, expect, beforeEach } from 'vitest';
import { mount } from '@vue/test-utils';
import { createPinia, setActivePinia } from 'pinia';
import router from '@/router';
import AppSidebar from '@/components/layout/AppSidebar.vue';

describe('AppSidebar Component', () => {
  beforeEach(() => {
    setActivePinia(createPinia());
  });

  it('renders the Story-First navigation: every original destination remains reachable', () => {
    const wrapper = mount(AppSidebar, {
      props: { collapsed: false },
      global: { plugins: [router] },
    });

    const links = wrapper.findAll('.nav-link');
    // 10 original destinations + the new Analysis Workspace entry = 11
    expect(links.length).toBe(11);

    const labels = links.map((l) => l.text());
    expect(labels).toContain('Overview');
    expect(labels).toContain('Activity & Notification');
    expect(labels).toContain('ST (Security Ticket)');
    expect(labels).toContain('Benchmark Library');
    expect(labels).toContain('Analysis Workspace');
    expect(labels).toContain('Generation Runs');
    expect(labels).toContain('Detection Rules');
    expect(labels).toContain('Evaluation');
    expect(labels).toContain('Research Experiment');
    expect(labels).toContain('Webhooks');
    expect(labels).toContain('Settings & Setting Status');
  });

  it('applies collapsed class when collapsed prop is true', () => {
    const wrapper = mount(AppSidebar, {
      props: { collapsed: true },
      global: { plugins: [router] },
    });

    expect(wrapper.classes()).toContain('collapsed');
  });

  it('emits toggle-collapse when collapse button is clicked on desktop', async () => {
    const wrapper = mount(AppSidebar, {
      props: { collapsed: false, canToggleCollapse: true },
      global: { plugins: [router] },
    });

    const collapseBtn = wrapper.find('.collapse-btn');
    expect(collapseBtn.exists()).toBe(true);
    await collapseBtn.trigger('click');
    expect(wrapper.emitted('toggle-collapse')).toBeTruthy();
  });

  it('hides collapse toggle button at tablet breakpoint when canToggleCollapse is false', () => {
    const wrapper = mount(AppSidebar, {
      props: { collapsed: true, canToggleCollapse: false },
      global: { plugins: [router] },
    });

    const collapseBtn = wrapper.find('.collapse-btn');
    expect(collapseBtn.exists()).toBe(false);
  });

  it('hides collapse toggle button when in mobile overlay mode', () => {
    const wrapper = mount(AppSidebar, {
      props: { collapsed: false, isMobileOverlay: true, canToggleCollapse: true },
      global: { plugins: [router] },
    });

    const collapseBtn = wrapper.find('.collapse-btn');
    expect(collapseBtn.exists()).toBe(false);
  });
});

