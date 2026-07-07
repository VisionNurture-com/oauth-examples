import { describe, it, expect } from "vitest";
import { deriveCodeChallenge } from "./pkce";

/**
 * Article 008 (sec02) — the well-known PKCE bug this series calls out.
 *
 * `crypto.subtle.digest` returns a Promise. If you forget `await`, you never hash the
 * verifier's bytes, so the derived code_challenge does NOT match the RFC 7636 value the
 * authorization server recomputes — every token request is then rejected.
 *
 * These two tests pin both sides: the awaited path equals the RFC 7636 Appendix B
 * challenge, and the un-awaited path (what the buggy draft produced) does not.
 */
describe("PKCE async bug (article 008)", () => {
  const verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
  const rfcChallenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

  it("awaited: derives the RFC 7636 Appendix B challenge", async () => {
    expect(await deriveCodeChallenge(verifier)).toBe(rfcChallenge);
  });

  it("not awaited: String(Promise) yields '[object Promise]', not the challenge", () => {
    // Reproduce the bug: encode the un-awaited digest the way the broken draft did.
    const digestPromise = crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
    expect(String(digestPromise)).toBe("[object Promise]");
    const buggyChallenge = Buffer.from(String(digestPromise)).toString("base64url");
    expect(buggyChallenge).not.toBe(rfcChallenge); // the AS would reject this
  });
});
