package com.example.memo.agent;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

/**
 * memo-agent: an AI/MCP client that reads Memo notes on behalf of the signed-in user (article 018).
 *
 * <p>The teaching claim of article 018 is that MCP invents no new authorization: an MCP client is an
 * ordinary OAuth 2.1 client. So memo-agent is a plain Spring {@code oauth2Login()} client — the same
 * shape as memo-portal (article 010), deliberately <em>not</em> using Spring AI or any MCP starter,
 * so the OAuth mechanics stay in plain sight.
 *
 * <p>The one thing it adds over memo-portal is RFC 8707 audience binding: it sends the
 * {@code resource} parameter (the notes API's canonical URI) on both the authorization request and
 * the token request, so the access token it receives is pinned ({@code aud}) to the resource server
 * it will call. See {@link SecurityConfig} and {@link AgentController}.
 */
@SpringBootApplication
public class MemoAgentApplication {

	public static void main(String[] args) {
		SpringApplication.run(MemoAgentApplication.class, args);
	}
}
