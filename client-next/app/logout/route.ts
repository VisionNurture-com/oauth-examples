import { NextResponse } from "next/server";
import { cookieNames, oauthConfig } from "@/lib/oauth";

/** Clear the local session (access token cookie) and return home. */
export async function GET() {
  const response = NextResponse.redirect(new URL("/", oauthConfig.clientBaseUrl));
  response.cookies.delete(cookieNames.accessToken);
  return response;
}
