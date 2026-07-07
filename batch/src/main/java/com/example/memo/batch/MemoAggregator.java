package com.example.memo.batch;

import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

import org.springframework.security.oauth2.client.AuthorizedClientServiceOAuth2AuthorizedClientManager;
import org.springframework.security.oauth2.client.OAuth2AuthorizeRequest;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClient;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestClient;

/**
 * Reads the Memo notes API as the {@code memo-batch} client and summarises the notes — the kind
 * of work a nightly job does. There is no logged-in user anywhere in this flow: the token
 * represents the application itself.
 */
@Component
public class MemoAggregator {

	/** Registration id from application.yml; also the principal name for a client-credentials token. */
	private static final String CLIENT_REGISTRATION_ID = "memo-batch";

	private final AuthorizedClientServiceOAuth2AuthorizedClientManager authorizedClientManager;
	private final RestClient memoApiClient;

	public MemoAggregator(AuthorizedClientServiceOAuth2AuthorizedClientManager authorizedClientManager,
			RestClient memoApiClient) {
		this.authorizedClientManager = authorizedClientManager;
		this.memoApiClient = memoApiClient;
	}

	/** Groups the notes by owner and counts them — a stand-in for real aggregation work. */
	public Map<String, Long> notesPerOwner() {
		return fetchNotes().stream()
				.collect(Collectors.groupingBy(Note::owner, Collectors.counting()));
	}

	/** Fetches all notes, attaching a freshly-managed client-credentials access token. */
	private List<Note> fetchNotes() {
		Note[] notes = this.memoApiClient.get()
				.uri("/api/notes")
				.headers(headers -> headers.setBearerAuth(accessToken()))
				.retrieve()
				.body(Note[].class);
		return notes == null ? List.of() : List.of(notes);
	}

	/**
	 * Asks the authorized-client manager for a valid access token for {@code memo-batch}. On the
	 * first call the manager runs the client-credentials grant against the token endpoint; later
	 * calls reuse the cached token until it nears expiry. The principal name is just the client
	 * id — there is no user.
	 */
	private String accessToken() {
		OAuth2AuthorizeRequest request = OAuth2AuthorizeRequest
				.withClientRegistrationId(CLIENT_REGISTRATION_ID)
				.principal(CLIENT_REGISTRATION_ID)
				.build();
		OAuth2AuthorizedClient authorizedClient = this.authorizedClientManager.authorize(request);
		if (authorizedClient == null) {
			throw new IllegalStateException("Could not obtain a client-credentials token for " + CLIENT_REGISTRATION_ID);
		}
		return authorizedClient.getAccessToken().getTokenValue();
	}

	/** A Memo note as returned by the resource-server (only the fields the batch needs). */
	public record Note(long id, String owner, String title, String body) {
	}
}
