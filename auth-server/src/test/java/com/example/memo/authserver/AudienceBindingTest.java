package com.example.memo.authserver;

import java.net.CookieManager;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.nimbusds.jose.util.JSONObjectUtils;
import com.nimbusds.jwt.SignedJWT;
import org.junit.jupiter.api.Test;

import org.springframework.boot.test.context.SpringBootTest;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Article 018 — verifies RFC 8707 (Resource Indicators) audience binding on the Memo authorization
 * server, driving the {@code memo-agent} authorization-code + PKCE flow that an MCP client uses.
 *
 * <p>The teaching point: MCP adds no new grant. {@code memo-agent} is an ordinary OAuth 2.1
 * authorization-code client; the single addition is that it sends the {@code resource} parameter so
 * the issued access token's {@code aud} is pinned to the API it will call. These tests prove the
 * binding actually lands in {@code aud}, and pin down <em>which</em> request the authorization server
 * reads {@code resource} from in this Spring Authorization Server version:
 * <ul>
 * <li>sent at the <b>authorization endpoint</b> only → bound (stored on the authorization request);</li>
 * <li>sent at the <b>token endpoint</b> only → bound (additional parameter on the grant);</li>
 * <li>sent at <b>neither</b> → the token falls back to the single demo resource server.</li>
 * </ul>
 *
 * <p>Runs on the real port (9000) so {@code iss} matches, and uses the JDK {@link HttpClient} with a
 * single cookie jar to stay free of Spring test-client churn (same approach as
 * {@link OidcLoginIntegrationTest}).
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.DEFINED_PORT)
class AudienceBindingTest {

	private static final String ISSUER = "http://127.0.0.1:9000";
	private static final String CLIENT_ID = "memo-agent";
	private static final String CLIENT_SECRET = "memo-agent-secret";
	private static final String REDIRECT_URI = "http://127.0.0.1:8095/login/oauth2/code/memo-agent";
	private static final String NOTES_RESOURCE = "http://127.0.0.1:8080";
	private static final String OTHER_RESOURCE = "http://127.0.0.1:9999";
	private static final String DEFAULT_RESOURCE = "http://127.0.0.1:8080";

	private final HttpClient client = HttpClient.newBuilder()
			.cookieHandler(new CookieManager())
			.followRedirects(HttpClient.Redirect.NORMAL)
			.build();

	@Test
	void resourceAtAuthorizationEndpointBindsAudience() throws Exception {
		// resource is sent to /oauth2/authorize only (this is what the agent's
		// OAuth2AuthorizationRequestResolver does); it must still reach aud at token time.
		String accessToken = signInAndExchange(NOTES_RESOURCE, null);

		assertThat(audienceOf(accessToken))
				.as("aud is bound to the resource sent at the authorization endpoint")
				.contains(NOTES_RESOURCE);
	}

	@Test
	void resourceAtTokenEndpointBindsAudience() throws Exception {
		// resource is sent to /oauth2/token only, proving the token-request path independently.
		String accessToken = signInAndExchange(null, OTHER_RESOURCE);

		assertThat(audienceOf(accessToken))
				.as("aud is bound to the resource sent at the token endpoint")
				.contains(OTHER_RESOURCE);
	}

	@Test
	void withoutResourceTheTokenFallsBackToTheDemoResourceServer() throws Exception {
		// No resource anywhere: the single demo resource server is used, so the pre-018 clients
		// (memo-web / memo-portal / …) keep working while audience validation is switched on.
		String accessToken = signInAndExchange(null, null);

		assertThat(audienceOf(accessToken))
				.as("aud falls back to the demo resource server when no resource is requested")
				.containsExactly(DEFAULT_RESOURCE);
	}

	// --- flow helpers -------------------------------------------------------

	/**
	 * Log alice in and run the authorization-code + PKCE exchange for {@code memo-agent}, optionally
	 * sending the RFC 8707 {@code resource} at the authorization endpoint and/or the token endpoint.
	 */
	private String signInAndExchange(String authorizeResource, String tokenResource) throws Exception {
		formLogin("alice", "password");
		String verifier = randomUrlSafe();
		String code = authorizeAndCaptureCode("openid notes.read", s256(verifier), authorizeResource);
		return exchangeCodeForAccessToken(code, verifier, tokenResource);
	}

	private void formLogin(String username, String password) throws Exception {
		String loginPage = get(ISSUER + "/login").body();
		Matcher csrf = Pattern.compile("name=\"_csrf\"[^>]*value=\"([^\"]+)\"").matcher(loginPage);
		assertThat(csrf.find()).as("CSRF token on login page").isTrue();
		String form = "username=" + enc(username) + "&password=" + enc(password) + "&_csrf=" + enc(csrf.group(1));
		HttpResponse<String> response = post(ISSUER + "/login", form, null);
		assertThat(response.uri().toString()).as("login should not bounce back to /login")
				.doesNotContain("/login");
	}

	private String authorizeAndCaptureCode(String scope, String challenge, String resource) throws Exception {
		String url = ISSUER + "/oauth2/authorize"
				+ "?response_type=code&client_id=" + CLIENT_ID
				+ "&scope=" + enc(scope)
				+ "&redirect_uri=" + enc(REDIRECT_URI)
				+ "&code_challenge=" + challenge + "&code_challenge_method=S256";
		if (resource != null) {
			url += "&resource=" + enc(resource);
		}
		// Do NOT follow the redirect to the agent (port 8095 is not running in the test).
		HttpClient noRedirect = HttpClient.newBuilder()
				.cookieHandler(this.client.cookieHandler().orElseThrow())
				.followRedirects(HttpClient.Redirect.NEVER)
				.build();
		HttpResponse<String> response = noRedirect.send(
				HttpRequest.newBuilder(URI.create(url)).GET().build(),
				HttpResponse.BodyHandlers.ofString());
		assertThat(response.statusCode()).as("authorize: " + response.body()).isEqualTo(302);
		String location = response.headers().firstValue("Location").orElseThrow();
		Matcher code = Pattern.compile("[?&]code=([^&]+)").matcher(location);
		assertThat(code.find()).as("authorization code in redirect: " + location).isTrue();
		return code.group(1);
	}

	/** Confidential client: authenticate with client_secret_basic and send the PKCE verifier. */
	private String exchangeCodeForAccessToken(String code, String verifier, String resource) throws Exception {
		String form = "grant_type=authorization_code"
				+ "&code=" + enc(code)
				+ "&redirect_uri=" + enc(REDIRECT_URI)
				+ "&code_verifier=" + enc(verifier);
		if (resource != null) {
			form += "&resource=" + enc(resource);
		}
		String basic = Base64.getEncoder()
				.encodeToString((CLIENT_ID + ":" + CLIENT_SECRET).getBytes(StandardCharsets.UTF_8));
		HttpResponse<String> response = post(ISSUER + "/oauth2/token", form, "Basic " + basic);
		assertThat(response.statusCode()).as("token endpoint: " + response.body()).isEqualTo(200);
		return (String) JSONObjectUtils.parse(response.body()).get("access_token");
	}

	private static java.util.List<String> audienceOf(String accessToken) throws Exception {
		return SignedJWT.parse(accessToken).getJWTClaimsSet().getAudience();
	}

	// --- low-level HTTP + PKCE ----------------------------------------------

	private HttpResponse<String> get(String url) throws Exception {
		return this.client.send(
				HttpRequest.newBuilder(URI.create(url)).GET().build(),
				HttpResponse.BodyHandlers.ofString());
	}

	private HttpResponse<String> post(String url, String form, String authorization) throws Exception {
		HttpRequest.Builder request = HttpRequest.newBuilder(URI.create(url))
				.header("Content-Type", "application/x-www-form-urlencoded")
				.POST(HttpRequest.BodyPublishers.ofString(form));
		if (authorization != null) {
			request.header("Authorization", authorization);
		}
		return this.client.send(request.build(), HttpResponse.BodyHandlers.ofString());
	}

	private static String s256(String verifier) throws Exception {
		byte[] digest = MessageDigest.getInstance("SHA-256").digest(verifier.getBytes(StandardCharsets.US_ASCII));
		return Base64.getUrlEncoder().withoutPadding().encodeToString(digest);
	}

	private static String randomUrlSafe() {
		byte[] bytes = new byte[32];
		new SecureRandom().nextBytes(bytes);
		return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
	}

	private static String enc(String value) {
		return URLEncoder.encode(value, StandardCharsets.UTF_8);
	}
}
