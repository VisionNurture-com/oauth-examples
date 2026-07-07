/** OAuth / Memo endpoints. Overridable by env for dual-env (macOS local / CI). */
export const oauthConfig = {
  authServer: process.env.AUTH_SERVER_URL ?? "http://127.0.0.1:9000",
  resourceServer: process.env.RESOURCE_SERVER_URL ?? "http://127.0.0.1:8080",
  clientId: process.env.OAUTH_CLIENT_ID ?? "memo-web",
  // This app's own base URL. Used for post-flow redirects: Next's request.url can
  // normalize the host to "localhost", which would drop cookies set for 127.0.0.1.
  clientBaseUrl: process.env.CLIENT_BASE_URL ?? "http://127.0.0.1:3000",
  redirectUri: process.env.OAUTH_REDIRECT_URI ?? "http://127.0.0.1:3000/callback",
  scope: "openid notes.read notes.write",
};

export const cookieNames = {
  verifier: "pkce_verifier",
  state: "oauth_state",
  accessToken: "access_token",
} as const;
