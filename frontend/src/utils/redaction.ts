/**
 * Redaction utility for sensitive delivery fields, target URLs, and diagnostic strings.
 * Ensures credentials, tokens, and secrets are masked before rendering or copying.
 */

const SENSITIVE_PARAM_REGEX = /^(token|secret|key|api_key|apikey|auth|authorization|password|pass|sig|signature|bearer|access_token|refresh_token|private_key|signing_secret|client_secret)$/i;

/**
 * Safely redacts sensitive credentials from URLs (userinfo, query params, hash).
 * Preserves hostname, protocol, path, and non-sensitive query parameters for debugging.
 */
export function redactUrl(url: string | null | undefined): string {
  if (!url || typeof url !== 'string') return '—';
  const trimmed = url.trim();
  if (trimmed === '' || trimmed === 'NOT_CONFIGURED' || trimmed === '—') {
    return trimmed || '—';
  }

  try {
    const parsed = new URL(trimmed);

    // 1. Redact Userinfo (user:password@)
    if (parsed.username || parsed.password) {
      parsed.username = parsed.username ? '***' : '';
      parsed.password = parsed.password ? '***' : '';
    }

    // 2. Redact Sensitive Query Parameters
    const params = new URLSearchParams(parsed.search);
    let modified = false;
    for (const key of Array.from(params.keys())) {
      if (SENSITIVE_PARAM_REGEX.test(key)) {
        params.set(key, 'REDACTED');
        modified = true;
      }
    }
    if (modified) {
      parsed.search = params.toString();
    }

    // 3. Redact Hash fragment if contains sensitive key-value pairs
    if (parsed.hash) {
      parsed.hash = parsed.hash.replace(
        /(token|secret|key|password|sig|bearer)=([^&]+)/gi,
        '$1=REDACTED'
      );
    }

    return parsed.toString();
  } catch {
    // Fallback regex masking for non-standard or malformed URLs
    return trimmed
      .replace(/:\/\/[^@/\s]+:[^@/\s]+@/g, '://***:***@')
      .replace(/([?&])(token|secret|key|api_key|apikey|auth|password|sig)=([^&\s]+)/gi, '$1$2=REDACTED');
  }
}

/**
 * Redacts sensitive credentials, API keys, and bearer tokens from error and diagnostic messages.
 */
export function redactDiagnostic(text: string | null | undefined): string {
  if (!text || typeof text !== 'string') return 'No delivery error recorded.';
  return text
    // Redact Bearer tokens
    .replace(/Bearer\s+[A-Za-z0-9_\-\.]+/gi, 'Bearer REDACTED')
    // Redact URL userinfo embedded in error messages
    .replace(/:\/\/[^@/\s]+:[^@/\s]+@/g, '://***:***@')
    // Redact query parameter patterns in error traces
    .replace(/([?&])(token|secret|key|api_key|apikey|auth|password|sig)=([^&\s,]+)/gi, '$1$2=REDACTED')
    // Redact OpenAI / standard API key patterns (sk-...)
    .replace(/sk-[A-Za-z0-9]{10,}/gi, 'sk-***REDACTED***')
    // Redact Webhook secrets (whsec_...)
    .replace(/whsec_[A-Za-z0-9]{10,}/gi, 'whsec_***REDACTED***')
    // Redact password assignment in errors
    .replace(/(password|passwd|secret|api_key)\s*[:=]\s*['"]?[^\s'",]+['"]?/gi, '$1: REDACTED');
}
