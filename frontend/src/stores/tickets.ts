import { defineStore } from 'pinia';
import { ticketService } from '@/services/ticketService';
import type {
  TicketCreateRequest,
  TicketListQueryParams,
  TicketResponse,
  TicketSeverity,
  TicketStatus,
} from '@/types/tickets';
import type {
  GenerationCreateRequest,
  GenerationRunResponse,
} from '@/types/generation';

export const useTicketsStore = defineStore('tickets', {
  state: () => ({
    // Catalog list & pagination
    items: [] as TicketResponse[],
    total: 0,
    limit: 10,
    offset: 0,

    // Backend query filters
    severityFilter: '' as TicketSeverity | '',
    statusFilter: '' as TicketStatus | '',

    // In-page local search
    localSearch: '',

    // List loading / error
    listLoading: false,
    listError: null as unknown | null,

    // Selected ticket detail & race safety
    selectedTicketId: null as string | null,
    selectedTicket: null as TicketResponse | null,
    detailLoading: false,
    detailError: null as unknown | null,
    detailRequestSeq: 0,

    // Ticket ingestion / create
    createLoading: false,
    createError: null as unknown | null,

    // Synchronous rule generation
    generationLoading: false,
    generationError: null as unknown | null,
    lastGenerationRun: null as GenerationRunResponse | null,
  }),

  getters: {
    /**
     * Filtered subset of CURRENTLY LOADED rows for in-page search.
     * Strictly client-side presentation filter across ticket_id and title.
     * Does NOT alter backend pagination total or send queries to server.
     */
    visibleItems(state): TicketResponse[] {
      const q = state.localSearch.trim().toLowerCase();
      if (!q) {
        return state.items;
      }
      return state.items.filter((item) => {
        return (
          item.ticket_id.toLowerCase().includes(q) ||
          item.title.toLowerCase().includes(q)
        );
      });
    },

    totalPages(state): number {
      if (state.total === 0) return 1;
      return Math.ceil(state.total / state.limit);
    },

    currentPage(state): number {
      return Math.floor(state.offset / state.limit) + 1;
    },

    hasPreviousPage(state): boolean {
      return state.offset > 0;
    },

    hasNextPage(state): boolean {
      return state.offset + state.limit < state.total;
    },
  },

  actions: {
    async loadTickets(): Promise<void> {
      this.listLoading = true;
      this.listError = null;

      const params: TicketListQueryParams = {
        limit: this.limit,
        offset: this.offset,
      };

      if (this.severityFilter) {
        params.severity = this.severityFilter;
      }
      if (this.statusFilter) {
        params.status = this.statusFilter;
      }

      try {
        const response = await ticketService.list(params);
        this.items = response.items || [];
        this.total = response.total ?? 0;
        this.limit = response.limit ?? this.limit;
        this.offset = response.offset ?? this.offset;

        // If previously selected ticket is in newly loaded items, refresh selectedTicket reference
        if (this.selectedTicketId) {
          const matched = this.items.find(
            (t) => t.ticket_id === this.selectedTicketId
          );
          if (matched && !this.selectedTicket) {
            this.selectedTicket = matched;
          }
        }
      } catch (err) {
        this.listError = err;
      } finally {
        this.listLoading = false;
      }
    },

    async selectTicket(ticketId: string | null): Promise<void> {
      if (!ticketId) {
        this.selectedTicketId = null;
        this.selectedTicket = null;
        this.detailError = null;
        this.detailLoading = false;
        return;
      }

      this.selectedTicketId = ticketId;
      this.detailLoading = true;
      this.detailError = null;
      this.generationError = null;
      this.lastGenerationRun = null;

      // Increment sequence counter for race safety
      const currentSeq = ++this.detailRequestSeq;

      try {
        const detail = await ticketService.get(ticketId);

        // Guard against race condition: if selection changed before response returned, discard
        if (this.selectedTicketId !== ticketId || currentSeq !== this.detailRequestSeq) {
          return;
        }

        this.selectedTicket = detail;
      } catch (err) {
        if (this.selectedTicketId === ticketId && currentSeq === this.detailRequestSeq) {
          this.detailError = err;
        }
      } finally {
        if (this.selectedTicketId === ticketId && currentSeq === this.detailRequestSeq) {
          this.detailLoading = false;
        }
      }
    },

    async createTicket(request: TicketCreateRequest): Promise<TicketResponse> {
      this.createLoading = true;
      this.createError = null;

      try {
        const created = await ticketService.create(request);
        // Refresh ticket list to incorporate new entry
        await this.loadTickets();
        // Select newly created ticket
        await this.selectTicket(created.ticket_id);
        return created;
      } catch (err) {
        this.createError = err;
        throw err;
      } finally {
        this.createLoading = false;
      }
    },

    async generateForSelectedTicket(
      request: GenerationCreateRequest = {}
    ): Promise<GenerationRunResponse> {
      if (!this.selectedTicketId) {
        throw new Error('No security ticket is selected for generation.');
      }

      this.generationLoading = true;
      this.generationError = null;
      this.lastGenerationRun = null;

      try {
        const run = await ticketService.generate(
          this.selectedTicketId,
          request
        );
        this.lastGenerationRun = run;
        return run;
      } catch (err) {
        this.generationError = err;
        throw err;
      } finally {
        this.generationLoading = false;
      }
    },

    async setSeverityFilter(severity: TicketSeverity | ''): Promise<void> {
      this.severityFilter = severity;
      this.offset = 0;
      await this.loadTickets();
    },

    async setStatusFilter(status: TicketStatus | ''): Promise<void> {
      this.statusFilter = status;
      this.offset = 0;
      await this.loadTickets();
    },

    setLocalSearch(query: string): void {
      this.localSearch = query;
    },

    async nextPage(): Promise<void> {
      if (this.hasNextPage) {
        this.offset += this.limit;
        await this.loadTickets();
      }
    },

    async previousPage(): Promise<void> {
      if (this.hasPreviousPage) {
        this.offset = Math.max(0, this.offset - this.limit);
        await this.loadTickets();
      }
    },

    async goToPage(page: number): Promise<void> {
      const targetPage = Math.max(1, Math.min(page, this.totalPages));
      const targetOffset = (targetPage - 1) * this.limit;
      if (this.offset !== targetOffset) {
        this.offset = targetOffset;
        await this.loadTickets();
      }
    },

    async refresh(): Promise<void> {
      await this.loadTickets();
      if (this.selectedTicketId) {
        await this.selectTicket(this.selectedTicketId);
      }
    },
  },
});

