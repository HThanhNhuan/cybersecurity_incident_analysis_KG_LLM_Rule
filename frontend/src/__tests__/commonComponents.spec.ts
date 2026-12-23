import { describe, it, expect } from 'vitest';
import { mount } from '@vue/test-utils';
import PageHero from '@/components/common/PageHero.vue';
import PanelCard from '@/components/common/PanelCard.vue';
import SearchField from '@/components/common/SearchField.vue';
import FilterSelect from '@/components/common/FilterSelect.vue';
import GenerationRunInspector from '@/components/generation/GenerationRunInspector.vue';

describe('Additional Common & Generation Components', () => {
  describe('PageHero', () => {
    it('renders title, subtitle, eyebrow, and mode badge', () => {
      const wrapper = mount(PageHero, {
        props: {
          title: 'Detection Engineering Runs',
          subtitle: 'Live 12-stage AI execution inspector',
          eyebrow: 'OPERATIONAL WORKBENCH',
          mode: 'LIVE_GENERATION',
        },
      });

      expect(wrapper.text()).toContain('Detection Engineering Runs');
      expect(wrapper.text()).toContain('Live 12-stage AI execution inspector');
      expect(wrapper.text()).toContain('OPERATIONAL WORKBENCH');
      expect(wrapper.text()).toContain('12-Stage Pipeline (FastAPI)');
    });

    it('renders process steps strip when provided', () => {
      const wrapper = mount(PageHero, {
        props: {
          title: 'Ablation Workbench',
          processSteps: ['Ingestion', 'Retrieval', 'Fusion', 'Rule Validated'],
        },
      });

      expect(wrapper.find('.hero-process-strip').exists()).toBe(true);
      expect(wrapper.text()).toContain('Ingestion');
      expect(wrapper.text()).toContain('Rule Validated');
    });
  });

  describe('PanelCard', () => {
    it('renders title, subtitle, and default slot content', () => {
      const wrapper = mount(PanelCard, {
        props: { title: 'Pipeline Telemetry', subtitle: 'Real-time trace indicators' },
        slots: { default: '<div class="test-body">Content Body</div>' },
      });

      expect(wrapper.text()).toContain('Pipeline Telemetry');
      expect(wrapper.text()).toContain('Real-time trace indicators');
      expect(wrapper.find('.test-body').exists()).toBe(true);
    });

    it('applies highlight class when specified', () => {
      const wrapper = mount(PanelCard, {
        props: { highlight: 'cyan' },
      });

      expect(wrapper.classes()).toContain('highlight-cyan');
    });
  });

  describe('SearchField', () => {
    it('emits update:modelValue on input', async () => {
      const wrapper = mount(SearchField, {
        props: { modelValue: '' },
      });

      const input = wrapper.find('input');
      await input.setValue('APT29');
      expect(wrapper.emitted('update:modelValue')![0]).toEqual(['APT29']);
    });

    it('shows clear button when populated and emits clear on click', async () => {
      const wrapper = mount(SearchField, {
        props: { modelValue: 'T1059' },
      });

      const clearBtn = wrapper.find('.clear-btn');
      expect(clearBtn.exists()).toBe(true);

      await clearBtn.trigger('click');
      expect(wrapper.emitted('clear')).toBeTruthy();
      expect(wrapper.emitted('update:modelValue')![0]).toEqual(['']);
    });
  });

  describe('FilterSelect', () => {
    it('renders options and emits update:modelValue on selection change', async () => {
      const options = [
        { label: 'All Statuses', value: 'ALL' },
        { label: 'Delivered', value: 'DELIVERED' },
        { label: 'Failed', value: 'FAILED' },
      ];

      const wrapper = mount(FilterSelect, {
        props: { modelValue: 'ALL', options, label: 'Delivery Status' },
      });

      expect(wrapper.text()).toContain('Delivery Status');

      const select = wrapper.find('select');
      await select.setValue('DELIVERED');
      expect(wrapper.emitted('update:modelValue')![0]).toEqual(['DELIVERED']);
    });
  });

  describe('GenerationRunInspector', () => {
    it('renders lookup input and emits lookup on submit', async () => {
      const wrapper = mount(GenerationRunInspector, {
        props: { runId: '' },
      });

      const input = wrapper.find('.lookup-input');
      await input.setValue('gen-run-42');

      const form = wrapper.find('form');
      await form.trigger('submit');

      expect(wrapper.emitted('lookup')).toBeTruthy();
      expect(wrapper.emitted('lookup')![0]).toEqual(['gen-run-42']);
    });

    it('renders empty state when run is null and not loading', () => {
      const wrapper = mount(GenerationRunInspector, {
        props: { run: null, loading: false },
      });

      expect(wrapper.text()).toContain('No Generation Run Loaded');
    });

    it('renders run details and embedded PipelineStepper when run is provided', () => {
      const run = {
        id: 'run-alpha-123',
        status: 'RULE_READY',
        ticketId: 'ST-001',
        totalDurationMs: 4200,
        stages: [
          { stageName: 'CREATED', status: 'SUCCESS' as const, durationMs: 200 },
          { stageName: 'RULE_READY', status: 'SUCCESS' as const, durationMs: 400 },
        ],
      };

      const wrapper = mount(GenerationRunInspector, {
        props: { run },
      });

      expect(wrapper.text()).toContain('run-alpha-123');
      expect(wrapper.text()).toContain('ST-001');
      expect(wrapper.text()).toContain('4.20s');
      expect(wrapper.find('.pipeline-stepper-container').exists()).toBe(true);
    });
  });
});

