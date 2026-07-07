package com.example.memo.authserver;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.Base64;

import com.nimbusds.jwt.SignedJWT;
import org.junit.jupiter.api.Test;

import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Article 015 — verifies the client-credentials grant on the Memo authorization server, using
 * the {@code memo-batch} client that reads notes with no user present.
 *
 * <p>Unlike the authorization-code flow (articles 003/008), this grant has no browser, no
 * redirect and no resource owner: the client authenticates as itself at the token endpoint and
 * gets an access token back directly. These tests assert exactly that shape — a JWT access token
 * scoped to {@code notes.read}, with no {@code id_token} and no {@code refresh_token} (there is
 * no user to identify or to refresh on behalf of) — and that least privilege is enforced:
 * requesting {@code notes.write}, which {@code memo-batch} is not registered for, is rejected.
 *
 * <p>Uses the JDK {@link HttpClient} to stay independent of Spring test-client churn across
 * Boot 4.x (same choice as {@link AuthorizationServerSmokeTest}).
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class ClientCredentialsTokenTest {

	@LocalServerPort
	int port;

	private HttpResponse<String> requestToken(String clientId, String clientSecret, String scope) throws Exception {
		String basic = Base64.getEncoder()
				.encodeToString((clientId + ":" + clientSecret).getBytes(StandardCharsets.UTF_8));
		String form = "grant_type=client_credentials&scope=" + scope;
		HttpRequest request = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + this.port + "/oauth2/token"))
				.header("Authorization", "Basic " + basic)
				.header("Content-Type", "application/x-www-form-urlencoded")
				.POST(HttpRequest.BodyPublishers.ofString(form))
				.build();
		return HttpClient.newHttpClient().send(request, HttpResponse.BodyHandlers.ofString());
	}

	@Test
	void memoBatchGetsAJwtAccessTokenScopedToNotesRead() throws Exception {
		HttpResponse<String> response = requestToken("memo-batch", "memo-batch-secret", "notes.read");

		assertThat(response.statusCode()).isEqualTo(200);
		String body = response.body();
		assertThat(body).contains("\"access_token\"");
		assertThat(body).contains("\"token_type\":\"Bearer\"");
		assertThat(body).contains("\"scope\":\"notes.read\"");
		// Client credentials has no user: no ID token and no refresh token are issued.
		assertThat(body).doesNotContain("id_token");
		assertThat(body).doesNotContain("refresh_token");

		// The access token is a self-contained JWT: header.payload.signature (two dots).
		String accessToken = body.replaceAll("(?s).*\"access_token\":\"([^\"]+)\".*", "$1");
		assertThat(accessToken.chars().filter(c -> c == '.').count()).isEqualTo(2);

		// Article 017: there is no user behind a client-credentials token, so no user roles are
		// carried — the roles claim (if present) is empty. User RBAC never leaks into a machine token.
		SignedJWT jwt = SignedJWT.parse(accessToken);
		assertThat(jwt.getJWTClaimsSet().getStringListClaim("roles"))
				.as("machine token carries no user roles (article 017)").isNullOrEmpty();
	}

	@Test
	void requestingNotesWriteIsRejectedByLeastPrivilege() throws Exception {
		// memo-batch is registered for notes.read only. Asking for a scope it was not granted
		// must fail — the client cannot widen its own privileges at the token endpoint.
		HttpResponse<String> response = requestToken("memo-batch", "memo-batch-secret", "notes.write");

		assertThat(response.statusCode()).isEqualTo(400);
		assertThat(response.body()).contains("invalid_scope");
	}

	@Test
	void wrongClientSecretIsRejected() throws Exception {
		HttpResponse<String> response = requestToken("memo-batch", "wrong-secret", "notes.read");

		assertThat(response.statusCode()).isEqualTo(401);
	}
}
