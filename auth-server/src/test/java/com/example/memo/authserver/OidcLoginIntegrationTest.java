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
import java.time.Instant;
import java.util.Base64;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.util.JSONObjectUtils;
import com.nimbusds.jwt.SignedJWT;
import org.junit.jupiter.api.Test;

import org.springframework.boot.test.context.SpringBootTest;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * OIDC end-to-end at the protocol level (article 007): drive the authorization code + PKCE
 * flow with the {@code openid} scope, then prove the three things a client relies on for
 * authentication — discovery advertises the OIDC endpoints, an <b>ID token</b> is issued and
 * validates (signature + claims), and the <b>UserInfo</b> endpoint returns the subject.
 *
 * <p>Runs the authorization server on its real port (9000) so the {@code iss} claim and the
 * issued token match the configured issuer. Uses the JDK {@link HttpClient} to stay free of
 * Spring test-client version churn across Boot 4.x (same approach as the smoke test). JSON is
 * parsed with Nimbus {@link JSONObjectUtils} (already on the classpath) to avoid extra deps.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.DEFINED_PORT)
class OidcLoginIntegrationTest {

	private static final String ISSUER = "http://127.0.0.1:9000";
	private static final String CLIENT_ID = "memo-web";
	private static final String REDIRECT_URI = "http://127.0.0.1:3000/callback";

	// One cookie jar for the whole flow so the login session survives across requests.
	private final HttpClient client = HttpClient.newBuilder()
			.cookieHandler(new CookieManager())
			.followRedirects(HttpClient.Redirect.NORMAL)
			.build();

	@Test
	void discoveryAdvertisesOidcEndpoints() throws Exception {
		Map<String, Object> doc = JSONObjectUtils.parse(get(ISSUER + "/.well-known/openid-configuration").body());

		assertThat(doc.get("issuer")).isEqualTo(ISSUER);
		assertThat(doc.get("authorization_endpoint")).isNotNull();
		assertThat(doc.get("token_endpoint")).isNotNull();
		assertThat(doc.get("jwks_uri")).isNotNull();
		assertThat(doc.get("userinfo_endpoint")).isNotNull();               // OIDC UserInfo
		assertThat(doc.get("id_token_signing_alg_values_supported").toString()).contains("RS256");
		assertThat(doc.get("scopes_supported").toString()).contains("openid");
	}

	@Test
	void idTokenIsIssuedAndValidates() throws Exception {
		String nonce = randomUrlSafe();
		Tokens tokens = signInAndExchange("openid profile notes.read", nonce);

		assertThat(tokens.idToken()).as("id_token present for openid scope").isNotBlank();

		SignedJWT idToken = SignedJWT.parse(tokens.idToken());
		// Signature must verify against the AS published JWKS — never trust an unverified token.
		assertThat(idToken.verify(new RSASSAVerifier(signingKey()))).isTrue();

		var claims = idToken.getJWTClaimsSet();
		assertThat(claims.getIssuer()).isEqualTo(ISSUER);                   // who issued it
		assertThat(claims.getAudience()).contains(CLIENT_ID);              // issued for memo-web
		assertThat(claims.getSubject()).isNotBlank();                      // which user (alice)
		assertThat(claims.getExpirationTime().toInstant()).isAfter(Instant.now()); // not expired
		assertThat(claims.getStringClaim("nonce")).isEqualTo(nonce);       // replay protection
	}

	@Test
	void userInfoReturnsSubjectForAccessToken() throws Exception {
		Tokens tokens = signInAndExchange("openid profile", randomUrlSafe());

		HttpResponse<String> response = get(ISSUER + "/userinfo", "Bearer " + tokens.accessToken());

		assertThat(response.statusCode()).isEqualTo(200);
		assertThat(JSONObjectUtils.parse(response.body()).get("sub")).isNotNull();
	}

	// --- flow helpers -------------------------------------------------------

	/** Log alice in (form login) and exchange an authorization code (+PKCE) for tokens. */
	private Tokens signInAndExchange(String scope, String nonce) throws Exception {
		formLogin("alice", "password");

		String verifier = randomUrlSafe();
		String challenge = s256(verifier);
		String code = authorizeAndCaptureCode(scope, challenge, nonce);
		return exchangeCodeForTokens(code, verifier);
	}

	/** Fetch the default login page, read its CSRF token, and submit the credentials. */
	private void formLogin(String username, String password) throws Exception {
		String loginPage = get(ISSUER + "/login").body();
		Matcher csrf = Pattern.compile("name=\"_csrf\"[^>]*value=\"([^\"]+)\"").matcher(loginPage);
		assertThat(csrf.find()).as("CSRF token on login page").isTrue();

		String form = "username=" + enc(username)
				+ "&password=" + enc(password)
				+ "&_csrf=" + enc(csrf.group(1));
		HttpResponse<String> response = post(ISSUER + "/login", form, null);
		// On success Spring redirects away from /login (to "/", which this AS does not serve,
		// so the final landing may be 404). A failed login bounces back to /login?error.
		assertThat(response.uri().toString()).as("login should not bounce back to /login")
				.doesNotContain("/login");
	}

	/** Hit /oauth2/authorize with PKCE and pull the code out of the redirect Location. */
	private String authorizeAndCaptureCode(String scope, String challenge, String nonce) throws Exception {
		String url = ISSUER + "/oauth2/authorize"
				+ "?response_type=code&client_id=" + CLIENT_ID
				+ "&scope=" + enc(scope)
				+ "&redirect_uri=" + enc(REDIRECT_URI)
				+ "&code_challenge=" + challenge + "&code_challenge_method=S256"
				+ "&nonce=" + nonce;
		// Do NOT follow the redirect to memo-web (port 3000 is not running in the test).
		HttpClient noRedirect = HttpClient.newBuilder()
				.cookieHandler(this.client.cookieHandler().orElseThrow())
				.followRedirects(HttpClient.Redirect.NEVER)
				.build();
		HttpResponse<String> response = noRedirect.send(
				HttpRequest.newBuilder(URI.create(url)).GET().build(),
				HttpResponse.BodyHandlers.ofString());
		assertThat(response.statusCode()).isEqualTo(302);

		String location = response.headers().firstValue("Location").orElseThrow();
		Matcher code = Pattern.compile("[?&]code=([^&]+)").matcher(location);
		assertThat(code.find()).as("authorization code in redirect: " + location).isTrue();
		return code.group(1);
	}

	/** Exchange the code at /oauth2/token (public client -> code_verifier, no secret). */
	private Tokens exchangeCodeForTokens(String code, String verifier) throws Exception {
		String form = "grant_type=authorization_code"
				+ "&code=" + enc(code)
				+ "&redirect_uri=" + enc(REDIRECT_URI)
				+ "&client_id=" + CLIENT_ID
				+ "&code_verifier=" + enc(verifier);
		HttpResponse<String> response = post(ISSUER + "/oauth2/token", form, null);
		assertThat(response.statusCode()).as("token endpoint: " + response.body()).isEqualTo(200);

		Map<String, Object> body = JSONObjectUtils.parse(response.body());
		return new Tokens((String) body.get("access_token"), (String) body.get("id_token"));
	}

	/** The AS RSA public key from the published JWKS, used to verify the ID token signature. */
	private RSAKey signingKey() throws Exception {
		JWKSet jwks = JWKSet.parse(get(ISSUER + "/oauth2/jwks").body());
		return jwks.getKeys().get(0).toRSAKey();
	}

	// --- low-level HTTP + PKCE ----------------------------------------------

	private HttpResponse<String> get(String url) throws Exception {
		return get(url, null);
	}

	private HttpResponse<String> get(String url, String authorization) throws Exception {
		HttpRequest.Builder request = HttpRequest.newBuilder(URI.create(url)).GET();
		if (authorization != null) {
			request.header("Authorization", authorization);
		}
		return this.client.send(request.build(), HttpResponse.BodyHandlers.ofString());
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

	/** code_challenge = BASE64URL( SHA-256( ASCII(code_verifier) ) ). */
	private static String s256(String verifier) throws Exception {
		byte[] digest = MessageDigest.getInstance("SHA-256")
				.digest(verifier.getBytes(StandardCharsets.US_ASCII));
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

	private record Tokens(String accessToken, String idToken) {
	}
}
