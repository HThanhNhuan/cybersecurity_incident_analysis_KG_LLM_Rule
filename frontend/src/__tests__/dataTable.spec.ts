import { describe, it, expect } from 'vitest';
import { mount } from '@vue/test-utils';
import DataTable, { type TableColumn } from '@/components/common/DataTable.vue';

describe('DataTable Component', () => {
  const columns: TableColumn[] = [
    { key: 'id', label: 'ID', sortable: true },
    { key: 'name', label: 'Rule Name' },
    { key: 'status', label: 'Status' },
  ];

  const rows = [
    { id: '1', name: 'Rule Alpha', status: 'AVAILABLE' },
    { id: '2', name: 'Rule Beta', status: 'FAILED' },
  ];

  it('renders table headers and populated rows', () => {
    const wrapper = mount(DataTable, {
      props: { columns, rows },
    });

    const ths = wrapper.findAll('th');
    expect(ths.length).toBe(3);
    expect(ths[0].text()).toContain('ID');

    const tds = wrapper.findAll('td');
    expect(tds.length).toBe(6);
    expect(wrapper.text()).toContain('Rule Alpha');
    expect(wrapper.text()).toContain('Rule Beta');
  });

  it('renders empty state when rows array is empty', () => {
    const wrapper = mount(DataTable, {
      props: { columns, rows: [], emptyTitle: 'No security tickets' },
    });

    expect(wrapper.text()).toContain('No security tickets');
  });

  it('renders loading skeleton rows when loading is true', () => {
    const wrapper = mount(DataTable, {
      props: { columns, rows: [], loading: true },
    });

    expect(wrapper.findAll('.loading-row').length).toBe(4);
  });

  it('emits row-click when clickableRows is enabled and row is clicked', async () => {
    const wrapper = mount(DataTable, {
      props: { columns, rows, clickableRows: true },
    });

    const tr = wrapper.findAll('tbody tr')[0];
    await tr.trigger('click');
    expect(wrapper.emitted('row-click')).toBeTruthy();
    expect(wrapper.emitted('row-click')![0][0]).toEqual(rows[0]);
  });

  it('marks selected row with aria-selected and class', () => {
    const wrapper = mount(DataTable, {
      props: { columns, rows, selectedRowKey: '2' },
    });

    const trs = wrapper.findAll('tbody tr');
    expect(trs[0].classes()).not.toContain('is-selected');
    expect(trs[1].classes()).toContain('is-selected');
    expect(trs[1].attributes('aria-selected')).toBe('true');
  });

  it('emits sort event when sortable header is clicked', async () => {
    const wrapper = mount(DataTable, {
      props: { columns, rows },
    });

    const sortBtn = wrapper.find('.sort-header-btn');
    await sortBtn.trigger('click');
    expect(wrapper.emitted('sort')).toBeTruthy();
    expect(wrapper.emitted('sort')![0]).toEqual(['id', 'asc']);

    await sortBtn.trigger('click');
    expect(wrapper.emitted('sort')![1]).toEqual(['id', 'desc']);
  });
});

