/**
 * PKCE (RFC 7636) helpers built on the Web Crypto API.
 *
 * The well-known bug this fixes: `crypto.subtle.digest` is ASYNCHRONOUS — it returns a
 * Promise. Article 007's earlier draft called it without awaiting and hashed a
 * "[object Promise]" string, producing a code_challenge the auth server always rejected.
 * Here `deriveCodeChallenge` is async and awaited by every caller.
 */

/** Base64url-encode bytes without padding (RFC 7636 §3). */
function base64UrlEncode(bytes: Uint8Array): string {
  let binary = "";
  for (const b of bytes) {
    binary += String.fromCharCode(b);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/** Generate a high-entropy code_verifier (43–128 chars, RFC 7636 §4.1). */
export function generateCodeVerifier(): string {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  return base64UrlEncode(bytes); // 32 bytes -> 43 base64url chars
}

/**
 * Derive the S256 code_challenge: base64url(SHA-256(verifier)).
 * MUST be awaited — `crypto.subtle.digest` returns a Promise.
 */
export async function deriveCodeChallenge(verifier: string): Promise<string> {
  const data = new TextEncoder().encode(verifier);
  const digest = await crypto.subtle.digest("SHA-256", data);
  return base64UrlEncode(new Uint8Array(digest));
}

/** Opaque random value for the OAuth `state` parameter (CSRF defense). */
export function generateState(): string {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  return base64UrlEncode(bytes);
}
