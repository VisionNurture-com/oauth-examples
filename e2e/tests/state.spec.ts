import { test, expect } from "@playwright/test";

/**
 * Article 008 (sec03 / sec04) — state is the CSRF defense.
 *
 * A callback whose state does not match what the client issued must be rejected instead
 * of exchanging the code for tokens. Here the visitor lands on /callback directly, with a
 * forged code and state and no prior /login — so there is no matching state cookie. The
 * app must refuse the exchange and stay signed out.
 */
test("callback with a forged/missing state is rejected (CSRF defense)", async ({ page }) => {
  await page.goto("/callback?code=forged-code&state=attacker-state");

  // The callback finds no matching state cookie, redirects home with an error, and the
  // visitor is NOT signed in — the login link is shown, the signed-in marker is absent.
  await expect(page.getByTestId("login-link")).toBeVisible();
  await expect(page.getByTestId("signed-in")).toHaveCount(0);
});
