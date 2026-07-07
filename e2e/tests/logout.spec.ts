import { test, expect } from "@playwright/test";

/**
 * RP-Initiated Logout (article 012). memo-portal (Spring, oauth2Login) and memo-web (Next.js)
 * share one authorization server, so signing in once signs into both (SSO, article 010). This
 * test proves the reverse: logging out of memo-portal ends the *shared* AS session, so a fresh
 * login has to authenticate again. That is a global logout, not just a local one.
 */
test("logging out of memo-portal ends the shared AS session (global logout)", async ({ page }) => {
  // 1. Sign into memo-portal — this establishes the session at the authorization server.
  await page.goto("http://127.0.0.1:8090/");
  await page.fill("#username", "alice");
  await page.fill("#password", "password");
  await page.click('button[type="submit"]');
  await expect(page.getByTestId("portal-signed-in")).toContainText("alice");

  // 2. memo-web signs in silently through the shared AS session — no password prompt (SSO).
  await page.goto("http://127.0.0.1:3000/");
  await page.getByTestId("login-link").click();
  await expect(page.getByTestId("signed-in")).toBeVisible();
  await expect(page.locator("#username")).toHaveCount(0);

  // 3. Log out of memo-portal. RP-Initiated Logout forwards the browser to the AS
  //    end_session_endpoint, which ends the shared session. The portal then requires auth
  //    again, so the browser lands back on the AS login form.
  await page.goto("http://127.0.0.1:8090/");
  await page.getByTestId("portal-logout").click();

  // 4. The shared AS session is gone: a password prompt is required again. In step 2 the
  //    second app got in without one — that contrast is the logout propagation.
  await expect(page.locator("#username")).toBeVisible();
});
