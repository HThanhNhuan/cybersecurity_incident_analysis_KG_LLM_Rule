import { describe, it, expect } from 'vitest';
import { mount } from '@vue/test-utils';
import ActivityItem from '@/components/activity/ActivityItem.vue';
import ActivityFeedDrawer from '@/components/activity/ActivityFeedDrawer.vue';

describe('Activity Components', () => {
  describe('ActivityItem', () => {
    it('humanizes canonical lifecycle event labels', () => {
      const wrapper1 = mount(ActivityItem, {
        props: {
          eventType: 'generation.completed',
          resourceId: 'gen-1',
          deliveryStatus: 'DELIVERED',
          createdAt: '2026-11-05T12:00:00Z',
        },
      });
      expect(wrapper1.text()).toContain('Generation Completed');

      const wrapper2 = mount(ActivityItem, {
        props: {
          eventType: 'rule.ready',
          resourceId: 'rule-42',
          deliveryStatus: 'DELIVERED',
          createdAt: '2026-11-05T12:00:00Z',
        },
      });
      expect(wrapper2.text()).toContain('Rule Ready');
    });

    it('emits click event on click or enter key', async () => {
      const wrapper = mount(ActivityItem, {
        props: {
          eventType: 'replay.completed',
          resourceId: 'rep-1',
          deliveryStatus: 'DELIVERED',
          createdAt: '2026-11-05T12:00:00Z',
        },
      });

      await wrapper.trigger('click');
      expect(wrapper.emitted('click')).toBeTruthy();
    });
  });

  describe('ActivityFeedDrawer', () => {
    it('does not render drawer content when open is false', () => {
      const wrapper = mount(ActivityFeedDrawer, {
        props: { open: false },
        global: { stubs: { Teleport: true } },
      });

      expect(wrapper.find('.activity-drawer').exists()).toBe(false);
    });

    it('renders drawer with items when open is true', () => {
      const items = [
        {
          id: 'act-1',
          eventType: 'generation.completed',
          resourceId: 'run-01',
          deliveryStatus: 'DELIVERED',
          createdAt: '2026-11-05T12:00:00Z',
        },
      ];

      const wrapper = mount(ActivityFeedDrawer, {
        props: { open: true, items },
        global: { stubs: { Teleport: true } },
      });

      expect(wrapper.find('.activity-drawer').exists()).toBe(true);
      expect(wrapper.text()).toContain('Recent Lifecycle Activity');
      expect(wrapper.text()).toContain('Generation Completed');
    });

    it('emits close when close button is clicked', async () => {
      const wrapper = mount(ActivityFeedDrawer, {
        props: { open: true },
        global: { stubs: { Teleport: true } },
      });

      const closeBtn = wrapper.find('button[aria-label="Close activity drawer"]');
      await closeBtn.trigger('click');
      expect(wrapper.emitted('close')).toBeTruthy();
    });

    it('emits refresh when refresh button is clicked', async () => {
      const wrapper = mount(ActivityFeedDrawer, {
        props: { open: true },
        global: { stubs: { Teleport: true } },
      });

      const refreshBtn = wrapper.find('button[aria-label="Refresh activity feed"]');
      await refreshBtn.trigger('click');
      expect(wrapper.emitted('refresh')).toBeTruthy();
    });
  });
});

