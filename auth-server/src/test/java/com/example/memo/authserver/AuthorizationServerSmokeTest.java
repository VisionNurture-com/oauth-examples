package com.example.memo.authserver;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;

import org.junit.jupiter.api.Test;

import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Verifies the authorization server actually serves its protocol endpoints — not just
 * that the Spring context loads. Checks OIDC discovery, JWKS, and that the authorization
 * endpoint challenges an unauthenticated user (redirect to login).
 *
 * <p>Uses the JDK {@link HttpClient} to stay independent of Spring test-client version
 * churn across Boot 4.x.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class AuthorizationServerSmokeTest {

	@LocalServerPort
	int port;

	private String base() {
		return "http://127.0.0.1:" + this.port;
	}

	private HttpResponse<String> get(String path, boolean followRedirects) throws Exception {
		HttpClient client = HttpClient.newBuilder()
				.followRedirects(followRedirects ? HttpClient.Redirect.NORMAL : HttpClient.Redirect.NEVER)
				.build();
		HttpRequest request = HttpRequest.newBuilder(URI.create(base() + path)).GET().build();
		return client.send(request, HttpResponse.BodyHandlers.ofString());
	}

	@Test
	void oidcDiscoveryIsPublished() throws Exception {
		HttpResponse<String> response = get("/.well-known/openid-configuration", true);
		assertThat(response.statusCode()).isEqualTo(200);
		assertThat(response.body())
				.contains("\"issuer\":\"http://127.0.0.1:9000\"")
				.contains("authorization_endpoint")
				.contains("token_endpoint")
				.contains("\"S256\"");   // PKCE code challenge method advertised
	}

	@Test
	void jwksEndpointExposesSigningKey() throws Exception {
		HttpResponse<String> response = get("/oauth2/jwks", true);
		assertThat(response.statusCode()).isEqualTo(200);
		assertThat(response.body()).contains("\"kty\":\"RSA\"");
	}

	@Test
	void authorizationEndpointChallengesUnauthenticatedUser() throws Exception {
		HttpResponse<String> response = get(
				"/oauth2/authorize?response_type=code&client_id=memo-web"
						+ "&scope=notes.read&redirect_uri=http://127.0.0.1:3000/callback"
						+ "&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
						+ "&code_challenge_method=S256",
				false);
		// Unauthenticated resource owner is redirected to the login page (302).
		assertThat(response.statusCode()).isEqualTo(302);
		assertThat(response.headers().firstValue("Location")).get()
				.asString().contains("/login");
	}
}
