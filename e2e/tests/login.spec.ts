import { test, expect } from "@playwright/test";

/**
 * Happy path: an unauthenticated visitor signs in through the authorization server
 * (PKCE authorization code flow) and sees the Memo notes returned by the resource-server.
 */
test("alice signs in with PKCE and sees her notes", async ({ page }) => {
  await page.goto("/");

  // Not signed in yet.
  await expect(page.getByTestId("login-link")).toBeVisible();
  await page.getByTestId("login-link").click();

  // Spring Authorization Server default login form.
  await page.fill("#username", "alice");
  await page.fill("#password", "password");
  await page.click('button[type="submit"]');

  // Back on memo-web after code -> token exchange; notes are loaded from resource-server.
  await expect(page.getByTestId("signed-in")).toBeVisible();
  const notes = page.getByTestId("notes-list");
  await expect(notes).toBeVisible();
  await expect(notes).toContainText("Shopping");
  await expect(notes).toContainText("write the OAuth series");
});

test("signing out returns to the login link", async ({ page }) => {
  await page.goto("/");
  await page.getByTestId("login-link").click();
  await page.fill("#username", "alice");
  await page.fill("#password", "password");
  await page.click('button[type="submit"]');
  await expect(page.getByTestId("signed-in")).toBeVisible();

  await page.getByTestId("logout-link").click();
  await expect(page.getByTestId("login-link")).toBeVisible();
});
