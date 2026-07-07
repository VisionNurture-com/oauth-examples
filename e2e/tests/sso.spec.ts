import { test, expect } from "@playwright/test";

/**
 * Single sign-on (article 010) across two clients of the same authorization server:
 * memo-portal (Spring, oauth2Login) and memo-web (Next.js). Signing in once at the AS lets
 * the second app in without a second password prompt — that is what SSO means.
 */
test("signing into memo-portal signs alice into memo-web too (SSO)", async ({ page }) => {
  // 1. memo-portal requires authentication, so Spring sends the browser to the AS login form.
  await page.goto("http://127.0.0.1:8090/");
  await page.fill("#username", "alice");
  await page.fill("#password", "password");
  await page.click('button[type="submit"]');
  await expect(page.getByTestId("portal-signed-in")).toContainText("alice");

  // 2. Now open memo-web and start login. The AS already holds alice's session, so it issues
  //    a code without asking for a password again -> memo-web signs in silently.
  await page.goto("http://127.0.0.1:3000/");
  await page.getByTestId("login-link").click();
  await expect(page.getByTestId("signed-in")).toBeVisible();

  // Proof it was SSO: no login form was presented on the second app.
  await expect(page.locator("#username")).toHaveCount(0);
  await expect(page.getByTestId("notes-list")).toBeVisible();
});
