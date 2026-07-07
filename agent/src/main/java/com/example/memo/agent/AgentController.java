package com.example.memo.agent;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClient;
import org.springframework.security.oauth2.client.annotation.RegisteredOAuth2AuthorizedClient;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.client.RestClient;

/**
 * Proves the audience-bound token works end to end (article 018): memo-agent calls the notes API on
 * behalf of the signed-in user (alice) with the access token {@code oauth2Login()} obtained for it.
 *
 * <p>Because that token was minted with the RFC 8707 {@code resource} parameter, its {@code aud} is
 * pinned to the notes resource server — so the resource server (which validates {@code aud}) accepts
 * it. The same token would be rejected by any other resource server. Nothing here is MCP-specific:
 * it is a bearer token on an HTTP call.
 */
@RestController
public class AgentController {

	private final RestClient restClient = RestClient.create();
	private final String notesApi;

	public AgentController(@Value("${memo.resource-uri}") String resourceUri) {
		this.notesApi = resourceUri + "/api/notes";
	}

	/**
	 * Reads the user's notes through the resource server using the authorized client's access token.
	 * {@code @RegisteredOAuth2AuthorizedClient} hands us the token {@code oauth2Login()} already
	 * acquired; we just forward it as a bearer token.
	 */
	@GetMapping("/agent/notes")
	public String notes(@RegisteredOAuth2AuthorizedClient("memo-agent") OAuth2AuthorizedClient authorizedClient) {
		String accessToken = authorizedClient.getAccessToken().getTokenValue();
		return this.restClient.get()
				.uri(this.notesApi)
				.header("Authorization", "Bearer " + accessToken)
				.retrieve()
				.body(String.class);
	}
}
