/**
 * Deterministic Test Network Guard (APP-4.4E / E3-B0 & B0.1 Hardening).
 * Prevents any unit test from opening real network sockets (to localhost:8000,
 * Splunk, or external hosts).
 *
 * Enforces zero-unmocked-request strict isolation across all URLs and HTTP methods.
 */
import { beforeEach, afterEach } from 'vitest';

export interface BlockedNetworkCall {
  method: string;
  url: string;
  timestamp: number;
  stack?: string;
}

export const TEST_API_BASE_URL = 'http://api.test.invalid/api/v1';

let activeBlockedCalls: BlockedNetworkCall[] = [];
let isStrictMode = true;

export function getBlockedNetworkCalls(): BlockedNetworkCall[] {
  return [...activeBlockedCalls];
}

export function clearBlockedNetworkCalls(): void {
  activeBlockedCalls = [];
}

export function setNetworkGuardStrictMode(strict: boolean): void {
  isStrictMode = strict;
}

export function isNetworkGuardStrictMode(): boolean {
  return isStrictMode;
}

/**
 * Intercepts unmocked fetch requests before any socket is opened.
 * Throws TypeError matching browser / Node network failure conventions.
 */
export function guardFetch(input: RequestInfo | URL, init?: RequestInit): Promise<Response> {
  const method = (
    init?.method ||
    (typeof input === 'object' && input !== null && 'method' in input
      ? (input as Request).method
      : 'GET') ||
    'GET'
  ).toUpperCase();

  const url =
    typeof input === 'string'
      ? input
      : input instanceof URL
        ? input.toString()
        : (input as Request).url;

  const stack = new Error().stack;

  const record: BlockedNetworkCall = {
    method,
    url,
    timestamp: Date.now(),
    stack,
  };

  activeBlockedCalls.push(record);

  const errorMsg = `[NetworkGuard] Unmocked network request blocked: ${method} ${url}`;

  // Reject immediately without opening any network socket or connecting to any host
  return Promise.reject(new TypeError(errorMsg));
}

/**
 * Installs the network guard on all global environments.
 * Ensures protection persists across globalThis, window, and global.
 */
export function installGlobalNetworkGuard(): void {
  globalThis.fetch = guardFetch as typeof fetch;
  if (typeof window !== 'undefined') {
    window.fetch = guardFetch as typeof fetch;
  }
  if (typeof global !== 'undefined') {
    global.fetch = guardFetch as typeof fetch;
  }
}

// Initial installation at setup-file load time
installGlobalNetworkGuard();

beforeEach(() => {
  // Ensure fresh state and active guard before every single test
  activeBlockedCalls = [];
  installGlobalNetworkGuard();
});

afterEach(() => {
  try {
    if (activeBlockedCalls.length > 0) {
      const list = activeBlockedCalls.map((c) => `  - [${c.method}] ${c.url}`).join('\n');
      if (isStrictMode) {
        throw new Error(
          `[NetworkGuard] Strict mode violation: unmocked network request(s) detected during test:\n${list}\nAll network requests in unit tests must be mocked deterministically.`
        );
      } else {
        console.warn(`[NetworkGuard Diagnostic] Unmocked network request(s) detected:\n${list}`);
      }
    }
  } finally {
    // Crucial: always clear state and restore guard so errors/state never leak to next tests
    activeBlockedCalls = [];
    installGlobalNetworkGuard();
  }
});
