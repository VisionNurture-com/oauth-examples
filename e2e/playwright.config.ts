import { defineConfig, devices } from "@playwright/test";

const CI = !!process.env.CI;

/**
 * Boots the full Memo stack (auth-server + resource-server + client-next + client-spring) and
 * drives the PKCE authorization-code happy path (008) and the SSO flow across two clients
 * (010) headlessly. A green run here is the hard gate for the code articles (007/009/010 …).
 */
export default defineConfig({
  testDir: "./tests",
  fullyParallel: false,
  forbidOnly: CI,
  retries: CI ? 2 : 0, // absorb e2e flakiness (PROFILE §276)
  workers: 1,
  reporter: CI ? [["list"], ["html", { open: "never" }]] : "list",
  use: {
    baseURL: "http://127.0.0.1:3000",
    trace: "on-first-retry",
  },
  projects: [{ name: "chromium", use: { ...devices["Desktop Chrome"] } }],
  webServer: [
    {
      command: "java -jar ../auth-server/target/auth-server-0.0.1-SNAPSHOT.jar",
      url: "http://127.0.0.1:9000/.well-known/openid-configuration",
      reuseExistingServer: !CI,
      timeout: 120_000,
    },
    {
      command: "java -jar ../resource-server/target/resource-server-0.0.1-SNAPSHOT.jar",
      port: 8080,
      reuseExistingServer: !CI,
      timeout: 120_000,
    },
    {
      command: "npm --prefix ../client-next start",
      url: "http://127.0.0.1:3000",
      reuseExistingServer: !CI,
      timeout: 120_000,
    },
    {
      // memo-portal (Spring oauth2Login client) — the SSO partner for article 010.
      // It resolves the client registration from the AS discovery document at startup, so
      // wait for the auth-server to be ready first (Playwright starts web servers concurrently).
      command:
        "bash -c 'until curl -sf http://127.0.0.1:9000/.well-known/openid-configuration >/dev/null; do sleep 1; done; " +
        "exec java -jar ../client-spring/target/client-spring-0.0.1-SNAPSHOT.jar'",
      port: 8090,
      reuseExistingServer: !CI,
      timeout: 120_000,
    },
  ],
});
