import { NextRequest, NextResponse } from "next/server";
import { cookieNames, oauthConfig } from "@/lib/oauth";

/**
 * Handle the authorization-server redirect: validate state, then exchange the
 * authorization code + PKCE code_verifier for tokens at the token endpoint.
 * The access token is stored in an httpOnly cookie (never exposed to page JS).
 */
export async function GET(request: NextRequest) {
  const url = new URL(request.url);
  const code = url.searchParams.get("code");
  const returnedState = url.searchParams.get("state");
  const error = url.searchParams.get("error");

  // Always redirect against our own base URL (not request.url, which Next may report as
  // "localhost") so cookies set for 127.0.0.1 survive the redirect.
  const home = (path: string) => new URL(path, oauthConfig.clientBaseUrl);

  if (error) {
    return NextResponse.redirect(home(`/?error=${encodeURIComponent(error)}`));
  }

  const verifier = request.cookies.get(cookieNames.verifier)?.value;
  const expectedState = request.cookies.get(cookieNames.state)?.value;

  if (!code || !verifier || !returnedState || returnedState !== expectedState) {
    return NextResponse.redirect(home("/?error=invalid_callback"));
  }

  const body = new URLSearchParams({
    grant_type: "authorization_code",
    code,
    redirect_uri: oauthConfig.redirectUri,
    client_id: oauthConfig.clientId,
    code_verifier: verifier,
  });

  const tokenResponse = await fetch(new URL("/oauth2/token", oauthConfig.authServer), {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body,
    cache: "no-store",
  });

  if (!tokenResponse.ok) {
    return NextResponse.redirect(home("/?error=token_exchange_failed"));
  }

  const tokens = (await tokenResponse.json()) as { access_token: string; expires_in?: number };

  const response = NextResponse.redirect(home("/"));
  const secure = process.env.NODE_ENV === "production";
  response.cookies.set(cookieNames.accessToken, tokens.access_token, {
    httpOnly: true,
    sameSite: "lax",
    path: "/",
    secure,
    maxAge: tokens.expires_in ?? 300,
  });
  // One-time PKCE values are no longer needed.
  response.cookies.delete(cookieNames.verifier);
  response.cookies.delete(cookieNames.state);
  return response;
}
