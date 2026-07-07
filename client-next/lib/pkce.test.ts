import { describe, it, expect } from "vitest";
import { generateCodeVerifier, deriveCodeChallenge, generateState } from "./pkce";

describe("PKCE (RFC 7636)", () => {
  it("derives the S256 challenge from the RFC 7636 Appendix B test vector", async () => {
    // RFC 7636 Appendix B fixed vector.
    const verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    const challenge = await deriveCodeChallenge(verifier);
    expect(challenge).toBe("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
  });

  it("generates a verifier within the RFC length bounds (43–128) and url-safe", () => {
    const verifier = generateCodeVerifier();
    expect(verifier.length).toBeGreaterThanOrEqual(43);
    expect(verifier.length).toBeLessThanOrEqual(128);
    expect(verifier).toMatch(/^[A-Za-z0-9\-_]+$/); // base64url, no padding
  });

  it("derives a challenge that is itself base64url without padding", async () => {
    const challenge = await deriveCodeChallenge(generateCodeVerifier());
    expect(challenge).toMatch(/^[A-Za-z0-9\-_]+$/);
    expect(challenge).not.toContain("=");
  });

  it("produces distinct verifiers and states across calls", () => {
    expect(generateCodeVerifier()).not.toBe(generateCodeVerifier());
    expect(generateState()).not.toBe(generateState());
  });
});
