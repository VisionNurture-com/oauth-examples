package com.example.memo.authserver;

import java.net.CookieManager;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.nimbusds.jose.util.JSONObjectUtils;
import com.nimbusds.jwt.SignedJWT;
import org.junit.jupiter.api.Test;

import org.springframework.boot.test.context.SpringBootTest;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Article 016 — verifies the OAuth 2.0 Device Authorization Grant (RFC 8628) on the Memo
 * authorization server, using the {@code memo-device} client that runs on an input-constrained
 * device (a smart TV).
 *
 * <p>The shape this asserts is what makes the device flow different from the others:
 * <ul>
 * <li>The device gets a {@code device_code} + {@code user_code} from the device authorization
 * endpoint with no browser and no redirect (like client-credentials in article 015), but there
 * <em>is</em> a user this time.</li>
 * <li>Polling the token endpoint <em>before</em> the user authorizes returns
 * {@code authorization_pending} — the device must keep waiting.</li>
 * <li>The user authorizes on a second device (here: form login + entering the {@code user_code}
 * at the verification endpoint), after which polling returns a JWT access token whose subject is
 * the <em>user</em> (alice), not the client — unlike client-credentials.</li>
 * </ul>
 *
 * <p>Runs on the real port (9000) so {@code iss} matches, and uses the JDK {@link HttpClient}
 * with a single cookie jar to stay free of Spring test-client churn (same approach as
 * {@link OidcLoginIntegrationTest}).
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.DEFINED_PORT)
class DeviceCodeGrantTest {

	private static final String ISSUER = "http://127.0.0.1:9000";
	private static final String CLIENT_ID = "memo-device";
	private static final String DEVICE_CODE_GRANT = "urn:ietf:params:oauth:grant-type:device_code";

	// One cookie jar so the user's login session survives across the verification requests.
	private final HttpClient client = HttpClient.newBuilder()
			.cookieHandler(new CookieManager())
			.followRedirects(HttpClient.Redirect.NORMAL)
			.build();

	@Test
	void deviceFlowIssuesUserScopedTokenOnlyAfterApproval() throws Exception {
		// 1. The device requests a device_code + user_code. No user, no browser, no redirect_uri.
		Map<String, Object> auth = JSONObjectUtils.parse(
				post(ISSUER + "/oauth2/device_authorization", "client_id=" + CLIENT_ID + "&scope=notes.read").body());
		String deviceCode = (String) auth.get("device_code");
		String userCode = (String) auth.get("user_code");
		assertThat(deviceCode).as("device_code").isNotBlank();
		assertThat(userCode).as("user_code shown on the TV").isNotBlank();
		assertThat(auth.get("verification_uri")).as("where the user goes")
				.isEqualTo(ISSUER + "/oauth2/device_verification");
		assertThat(auth.get("expires_in")).as("device_code lifetime").isNotNull();

		// 2. Poll BEFORE the user approves -> authorization_pending (RFC 8628 §3.5). Keep waiting.
		HttpResponse<String> pending = pollToken(deviceCode);
		assertThat(pending.statusCode()).as("pending poll: " + pending.body()).isEqualTo(400);
		assertThat(pending.body()).contains("authorization_pending");

		// 3. The user authorizes on a second device: sign in, then enter the user_code.
		approveOnSecondDevice(userCode);

		// 4. Poll again -> the device now gets its tokens.
		HttpResponse<String> granted = pollToken(deviceCode);
		assertThat(granted.statusCode()).as("granted poll: " + granted.body()).isEqualTo(200);
		Map<String, Object> tokens = JSONObjectUtils.parse(granted.body());
		assertThat(tokens.get("access_token")).as("access_token").isNotNull();
		assertThat(tokens.get("token_type")).isEqualTo("Bearer");

		// The subject is the USER (alice) — the whole point of the device grant over
		// client-credentials, where the subject would be the client itself.
		SignedJWT accessToken = SignedJWT.parse((String) tokens.get("access_token"));
		assertThat(accessToken.getJWTClaimsSet().getSubject()).as("token subject is the user").isEqualTo("alice");
		assertThat(accessToken.getJWTClaimsSet().getStringListClaim("scope")).contains("notes.read");
		// Article 017: the access token also carries the user's roles (RBAC), so the resource
		// server can enforce ROLE_* alongside the SCOPE_* the client holds. alice is a ROLE_USER.
		assertThat(accessToken.getJWTClaimsSet().getStringListClaim("roles"))
				.as("roles claim carries the user's roles (article 017)").contains("USER");
	}

	@Test
	void pollingAnUnknownDeviceCodeIsRejected() throws Exception {
		HttpResponse<String> response = pollToken("not-a-real-device-code");
		assertThat(response.statusCode()).isEqualTo(400);
		assertThat(response.body()).contains("invalid_grant");
	}

	// --- flow helpers -------------------------------------------------------

	/** RFC 8628 token polling: grant_type=device_code, no client secret (public client). */
	private HttpResponse<String> pollToken(String deviceCode) throws Exception {
		String form = "grant_type=" + enc(DEVICE_CODE_GRANT)
				+ "&device_code=" + enc(deviceCode)
				+ "&client_id=" + CLIENT_ID;
		return post(ISSUER + "/oauth2/token", form);
	}

	/**
	 * Emulate the second device: log alice in, open the verification URI for the user_code, and
	 * approve the shown consent form (client_id / state / user_code / scope + CSRF). Approving is
	 * what flips the device authorization from pending to approved.
	 */
	private void approveOnSecondDevice(String userCode) throws Exception {
		formLogin("alice", "password");

		// The user opens verification_uri with the code (the "complete" URI a QR code would encode).
		HttpResponse<String> consentPage = get(ISSUER + "/oauth2/device_verification?user_code=" + enc(userCode));
		assertThat(consentPage.statusCode()).as("verification page").isEqualTo(200);

		// Approve: submit the consent form's hidden fields plus the requested scope.
		String html = consentPage.body();
		String form = "client_id=" + enc(inputValue(html, "client_id"))
				+ "&state=" + enc(inputValue(html, "state"))
				+ "&user_code=" + enc(userCode)
				+ "&scope=notes.read"
				+ "&_csrf=" + enc(inputValue(html, "_csrf"));
		HttpResponse<String> approved = post(ISSUER + "/oauth2/device_verification", form);
		// On approval SAS redirects to the success page "/", which this AS does not serve, so the
		// landing is a 404 at path "/". A rejected/incomplete consent re-renders the consent page
		// instead. So: approved == redirected to "/", not the consent page.
		assertThat(approved.uri().getPath()).as("approve landed at: " + approved.uri()).isEqualTo("/");
		assertThat(approved.body()).as("consent should be accepted, not re-shown")
				.doesNotContain("Consent required");
	}

	/** Fetch the default login page, read its CSRF token, and submit the credentials. */
	private void formLogin(String username, String password) throws Exception {
		String loginPage = get(ISSUER + "/login").body();
		String csrf = extractCsrf(loginPage);
		assertThat(csrf).as("CSRF token on login page").isNotNull();
		String form = "username=" + enc(username) + "&password=" + enc(password) + "&_csrf=" + enc(csrf);
		HttpResponse<String> response = post(ISSUER + "/login", form);
		assertThat(response.uri().toString()).as("login should not bounce back to /login")
				.doesNotContain("/login");
	}

	private static String extractCsrf(String html) {
		if (html == null) {
			return null;
		}
		Matcher matcher = Pattern.compile("name=\"_csrf\"[^>]*value=\"([^\"]+)\"").matcher(html);
		return matcher.find() ? matcher.group(1) : null;
	}

	/** Pull the value of a hidden {@code <input name="..." value="...">} out of an HTML form. */
	private static String inputValue(String html, String name) {
		Matcher matcher = Pattern
				.compile("<input[^>]*name=\"" + Pattern.quote(name) + "\"[^>]*value=\"([^\"]*)\"")
				.matcher(html);
		if (matcher.find()) {
			return matcher.group(1);
		}
		// Same field with value before name (attribute order is not guaranteed).
		matcher = Pattern
				.compile("<input[^>]*value=\"([^\"]*)\"[^>]*name=\"" + Pattern.quote(name) + "\"")
				.matcher(html);
		return matcher.find() ? matcher.group(1) : "";
	}

	// --- low-level HTTP -----------------------------------------------------

	private HttpResponse<String> get(String url) throws Exception {
		return this.client.send(
				HttpRequest.newBuilder(URI.create(url)).GET().build(),
				HttpResponse.BodyHandlers.ofString());
	}

	private HttpResponse<String> post(String url, String form) throws Exception {
		return this.client.send(
				HttpRequest.newBuilder(URI.create(url))
						.header("Content-Type", "application/x-www-form-urlencoded")
						.POST(HttpRequest.BodyPublishers.ofString(form))
						.build(),
				HttpResponse.BodyHandlers.ofString());
	}

	private static String enc(String value) {
		return URLEncoder.encode(value, StandardCharsets.UTF_8);
	}

	// Kept for readability of the assertions above.
	@SuppressWarnings("unused")
	private static List<String> scopes(SignedJWT jwt) throws Exception {
		return jwt.getJWTClaimsSet().getStringListClaim("scope");
	}
}
