import { NextResponse } from "next/server";
import { cookieNames, oauthConfig } from "@/lib/oauth";
import { deriveCodeChallenge, generateCodeVerifier, generateState } from "@/lib/pkce";

/**
 * Start the authorization code flow with PKCE.
 * Generates a code_verifier (kept in an httpOnly cookie) and redirects the browser to
 * the authorization server with the S256 code_challenge.
 */
export async function GET() {
  const verifier = generateCodeVerifier();
  const challenge = await deriveCodeChallenge(verifier); // async — must be awaited
  const state = generateState();

  const authorizeUrl = new URL("/oauth2/authorize", oauthConfig.authServer);
  authorizeUrl.searchParams.set("response_type", "code");
  authorizeUrl.searchParams.set("client_id", oauthConfig.clientId);
  authorizeUrl.searchParams.set("redirect_uri", oauthConfig.redirectUri);
  authorizeUrl.searchParams.set("scope", oauthConfig.scope);
  authorizeUrl.searchParams.set("state", state);
  authorizeUrl.searchParams.set("code_challenge", challenge);
  authorizeUrl.searchParams.set("code_challenge_method", "S256");

  const response = NextResponse.redirect(authorizeUrl);
  const secure = process.env.NODE_ENV === "production";
  response.cookies.set(cookieNames.verifier, verifier, { httpOnly: true, sameSite: "lax", path: "/", secure });
  response.cookies.set(cookieNames.state, state, { httpOnly: true, sameSite: "lax", path: "/", secure });
  return response;
}
