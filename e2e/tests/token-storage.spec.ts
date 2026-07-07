import { test, expect } from "@playwright/test";

/**
 * Article 011 (token storage): demonstrates *why* memo-web keeps the access token in an
 * httpOnly cookie instead of localStorage. After the normal PKCE sign-in (008), it proves:
 *   (1) the access-token cookie is flagged httpOnly + SameSite (from the browser's own
 *       cookie store, which reports these attributes),
 *   (2) the same token is NOT visible to page JavaScript via document.cookie — that is the
 *       XSS-read protection httpOnly buys, and
 *   (3) by contrast, any value a script puts in localStorage is readable by any script in the
 *       origin — the exposure an httpOnly cookie avoids.
 */
test("access token lives in an httpOnly, SameSite cookie — not readable by page JavaScript", async ({
  page,
}) => {
  // Sign in through the authorization server (PKCE authorization-code flow, as in 008).
  await page.goto("/");
  await page.getByTestId("login-link").click();
  await page.fill("#username", "alice");
  await page.fill("#password", "password");
  await page.click('button[type="submit"]');
  await expect(page.getByTestId("signed-in")).toBeVisible();

  // (1) The browser's cookie store reports the token cookie as httpOnly + SameSite.
  const cookies = await page.context().cookies();
  const tokenCookie = cookies.find((c) => c.name === "access_token");
  expect(tokenCookie, "the access_token cookie should exist after sign-in").toBeTruthy();
  expect(tokenCookie!.httpOnly).toBe(true);
  expect(tokenCookie!.sameSite).toBe("Lax");

  // (2) The token cookie is invisible to page JavaScript — httpOnly keeps XSS from reading it.
  const scriptVisibleCookies = await page.evaluate(() => document.cookie);
  expect(scriptVisibleCookies).not.toContain("access_token");

  // (3) Contrast: whatever a script writes to localStorage, any script can read back. This is
  //     the JS-readable exposure that storing a token in localStorage would create.
  const readBack = await page.evaluate(() => {
    localStorage.setItem("demo_token", "header.payload.signature");
    return localStorage.getItem("demo_token");
  });
  expect(readBack).toBe("header.payload.signature");
});
