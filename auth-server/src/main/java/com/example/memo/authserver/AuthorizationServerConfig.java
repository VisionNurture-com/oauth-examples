package com.example.memo.authserver;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.time.Duration;
import java.util.UUID;

import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.oidc.OidcScopes;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.server.authorization.client.InMemoryRegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.config.annotation.web.configuration.OAuth2AuthorizationServerConfiguration;
import org.springframework.security.config.annotation.web.configurers.oauth2.server.authorization.OAuth2AuthorizationServerConfigurer;
import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;
import org.springframework.security.oauth2.server.authorization.settings.OAuth2TokenFormat;
import org.springframework.security.oauth2.server.authorization.settings.TokenSettings;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.LoginUrlAuthenticationEntryPoint;

/**
 * Spring Authorization Server (Spring Security 7) configuration for the Memo world.
 *
 * <p>Registers the {@code memo-web} public client that must use PKCE (S256) with the
 * authorization code flow. Issues JWT access tokens carrying {@code notes.read} /
 * {@code notes.write} scopes that the resource-server validates.
 */
@Configuration(proxyBeanMethods = false)
public class AuthorizationServerConfig {

	/** Authorization Server endpoints (/oauth2/authorize, /oauth2/token, OIDC, JWKS). */
	@Bean
	@Order(1)
	public SecurityFilterChain authorizationServerSecurityFilterChain(HttpSecurity http,
			RegisteredClientRepository registeredClientRepository,
			AuthorizationServerSettings authorizationServerSettings) throws Exception {
		OAuth2AuthorizationServerConfigurer authorizationServerConfigurer =
				new OAuth2AuthorizationServerConfigurer();

		// A public device client (memo-device) sends only its client_id — no secret — so the
		// built-in providers do not authenticate it. These recognize it at the device
		// authorization and token endpoints (article 016).
		DeviceClientAuthenticationConverter deviceClientAuthenticationConverter =
				new DeviceClientAuthenticationConverter(
						authorizationServerSettings.getDeviceAuthorizationEndpoint());
		DeviceClientAuthenticationProvider deviceClientAuthenticationProvider =
				new DeviceClientAuthenticationProvider(registeredClientRepository);

		http
				.securityMatcher(authorizationServerConfigurer.getEndpointsMatcher())
				.with(authorizationServerConfigurer, authorizationServer ->
						authorizationServer
								// RFC 8628 Device Authorization Grant (article 016): the device
								// authorization endpoint issues device_code/user_code, and the
								// device verification endpoint is where the user (on a second
								// device) enters the user_code and authorizes.
								.deviceAuthorizationEndpoint(Customizer.withDefaults())
								.deviceVerificationEndpoint(Customizer.withDefaults())
								.clientAuthentication(clientAuthentication ->
										clientAuthentication
												.authenticationConverter(deviceClientAuthenticationConverter)
												.authenticationProvider(deviceClientAuthenticationProvider))
								.oidc(Customizer.withDefaults()))              // OIDC (userinfo, discovery)
				.authorizeHttpRequests(authorize -> authorize.anyRequest().authenticated())
				.exceptionHandling(exceptions -> exceptions
						.authenticationEntryPoint(new LoginUrlAuthenticationEntryPoint("/login")))
				.oauth2ResourceServer(resourceServer -> resourceServer.jwt(Customizer.withDefaults()));
		return http.build();
	}

	/**
	 * The Memo clients.
	 *
	 * <ul>
	 * <li>{@code memo-web} — Next.js SPA (article 008). Public client, so no secret and PKCE
	 * (S256) is mandatory.</li>
	 * <li>{@code memo-portal} — Spring MVC app (article 010). Server-side confidential client,
	 * so it authenticates with a client secret. Sharing this authorization server with
	 * {@code memo-web} is what makes single sign-on (SSO) work.</li>
	 * <li>{@code memo-opaque} / {@code memo-jwt} — article 012 demo clients. Both use the
	 * client-credentials grant so a script can fetch a token without a browser, and they differ
	 * only in access-token format: {@code memo-opaque} issues opaque (reference) tokens, so the
	 * resource-server must introspect them and revocation takes effect immediately;
	 * {@code memo-jwt} issues self-contained JWTs, so revocation does not reach the
	 * resource-server until the token expires.</li>
	 * </ul>
	 */
	@Bean
	public RegisteredClientRepository registeredClientRepository() {
		RegisteredClient memoWeb = RegisteredClient.withId(UUID.randomUUID().toString())
				.clientId("memo-web")
				// Public client: no secret, PKCE (S256) is mandatory.
				.clientAuthenticationMethod(ClientAuthenticationMethod.NONE)
				.authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
				.authorizationGrantType(AuthorizationGrantType.REFRESH_TOKEN)
				.redirectUri("http://127.0.0.1:3000/callback")
				.postLogoutRedirectUri("http://127.0.0.1:3000")
				.scope(OidcScopes.OPENID)
				.scope(OidcScopes.PROFILE)
				.scope("notes.read")
				.scope("notes.write")
				.clientSettings(ClientSettings.builder()
						.requireProofKey(true)          // PKCE required (S256)
						// Consent screen disabled for the minimal base so the happy-path e2e
						// stays version-independent; re-enable when demonstrating consent.
						.requireAuthorizationConsent(false)
						.build())
				.build();

		RegisteredClient memoPortal = RegisteredClient.withId(UUID.randomUUID().toString())
				.clientId("memo-portal")
				// Confidential client: authenticates with a secret. SG-20: fictional dev
				// secret only ({noop} = stored as plain text for the local demo).
				.clientSecret("{noop}memo-portal-secret")
				.clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
				.authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
				.authorizationGrantType(AuthorizationGrantType.REFRESH_TOKEN)
				// Spring Security's default redirect endpoint for oauth2Login.
				.redirectUri("http://127.0.0.1:8090/login/oauth2/code/memo-portal")
				.postLogoutRedirectUri("http://127.0.0.1:8090")
				.scope(OidcScopes.OPENID)
				.scope(OidcScopes.PROFILE)
				.scope("notes.read")
				.scope("notes.write")
				.clientSettings(ClientSettings.builder()
						.requireAuthorizationConsent(false)
						.build())
				.build();

		// Article 012 — demo client that receives OPAQUE (reference) access tokens. The
		// resource-server cannot read an opaque token itself, so it calls the introspection
		// endpoint on every request; that is what lets revocation take effect immediately.
		RegisteredClient memoOpaque = RegisteredClient.withId(UUID.randomUUID().toString())
				.clientId("memo-opaque")
				.clientSecret("{noop}memo-opaque-secret")
				.clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
				.authorizationGrantType(AuthorizationGrantType.CLIENT_CREDENTIALS)
				.scope("notes.read")
				.tokenSettings(TokenSettings.builder()
						.accessTokenFormat(OAuth2TokenFormat.REFERENCE)   // opaque token
						.build())
				.build();

		// Article 012 — counterpart that receives a self-contained JWT. The resource-server
		// validates it locally (signature + exp), so a revoked JWT keeps working until it
		// expires. A short lifetime is the pragmatic mitigation.
		RegisteredClient memoJwt = RegisteredClient.withId(UUID.randomUUID().toString())
				.clientId("memo-jwt")
				.clientSecret("{noop}memo-jwt-secret")
				.clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
				.authorizationGrantType(AuthorizationGrantType.CLIENT_CREDENTIALS)
				.scope("notes.read")
				.tokenSettings(TokenSettings.builder()
						.accessTokenFormat(OAuth2TokenFormat.SELF_CONTAINED)   // JWT (default, explicit here)
						.accessTokenTimeToLive(Duration.ofMinutes(5))
						.build())
				.build();

		// Article 015 — memo-batch. A background aggregation job that reads notes with NO user
		// present, so it uses the client-credentials grant: it authenticates as itself with a
		// client secret and gets a token straight from the token endpoint (no authorization
		// code, no redirect, no consent screen). It is granted ONLY notes.read (least
		// privilege): the job never writes, so requesting notes.write is rejected as
		// invalid_scope. The token is a self-contained JWT the resource-server validates locally.
		RegisteredClient memoBatch = RegisteredClient.withId(UUID.randomUUID().toString())
				.clientId("memo-batch")
				.clientSecret("{noop}memo-batch-secret")
				.clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
				.authorizationGrantType(AuthorizationGrantType.CLIENT_CREDENTIALS)
				.scope("notes.read")
				.tokenSettings(TokenSettings.builder()
						.accessTokenFormat(OAuth2TokenFormat.SELF_CONTAINED)   // JWT
						.accessTokenTimeToLive(Duration.ofMinutes(5))
						.build())
				.build();

		// Article 016 — memo-device. The Memo app running on an input-constrained device (a smart
		// TV): it cannot show a login form or let the user type a password comfortably. It uses the
		// device authorization grant (RFC 8628): the device asks the authorization server for a
		// device_code + user_code, shows the user_code on screen, and then POLLS the token endpoint
		// while the user authorizes on a second device (phone/laptop) at the verification URI.
		// It is a PUBLIC client (no secret — a TV cannot keep one) and is granted only notes.read.
		// REFRESH_TOKEN is included because a living-room device should not re-authorize every day.
		RegisteredClient memoDevice = RegisteredClient.withId(UUID.randomUUID().toString())
				.clientId("memo-device")
				.clientAuthenticationMethod(ClientAuthenticationMethod.NONE)
				.authorizationGrantType(AuthorizationGrantType.DEVICE_CODE)
				.authorizationGrantType(AuthorizationGrantType.REFRESH_TOKEN)
				.scope("notes.read")
				.clientSettings(ClientSettings.builder()
						// Consent screen off for the minimal base: entering the user_code while
						// signed in is enough to authorize. Re-enable to demonstrate consent.
						.requireAuthorizationConsent(false)
						.build())
				.build();

		// Article 018 — memo-agent. An AI/MCP client that reads Memo notes on behalf of the signed-in
		// user (alice). MCP invents no new authorization: memo-agent is a plain OAuth 2.1 client using
		// the authorization-code grant with PKCE, exactly like memo-web/memo-portal. The one thing it
		// adds is RFC 8707 audience binding — it sends resource=<notes API URI> so the issued access
		// token's aud is pinned to the resource server, which the resource server then verifies. It is
		// confidential (server-side agent, so it can hold a secret) and granted only openid + notes.read
		// (least privilege — the agent reads, it never writes). REFRESH_TOKEN lets it keep reading
		// without sending the user back through login each time.
		RegisteredClient memoAgent = RegisteredClient.withId(UUID.randomUUID().toString())
				.clientId("memo-agent")
				// Confidential client. SG-20: fictional dev secret only ({noop} = stored as plain text).
				.clientSecret("{noop}memo-agent-secret")
				.clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
				.authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
				.authorizationGrantType(AuthorizationGrantType.REFRESH_TOKEN)
				// Spring Security's default redirect endpoint for oauth2Login on the agent (port 8095).
				.redirectUri("http://127.0.0.1:8095/login/oauth2/code/memo-agent")
				.scope(OidcScopes.OPENID)
				.scope("notes.read")
				.clientSettings(ClientSettings.builder()
						.requireProofKey(true)          // PKCE required (S256)
						.requireAuthorizationConsent(false)
						.build())
				.build();

		return new InMemoryRegisteredClientRepository(
				memoWeb, memoPortal, memoOpaque, memoJwt, memoBatch, memoDevice, memoAgent);
	}

	/** RSA key used to sign JWT access / ID tokens. Regenerated per boot (dev only). */
	@Bean
	public JWKSource<SecurityContext> jwkSource() {
		KeyPair keyPair = generateRsaKey();
		RSAPublicKey publicKey = (RSAPublicKey) keyPair.getPublic();
		RSAPrivateKey privateKey = (RSAPrivateKey) keyPair.getPrivate();
		RSAKey rsaKey = new RSAKey.Builder(publicKey)
				.privateKey(privateKey)
				.keyID(UUID.randomUUID().toString())
				.build();
		return new ImmutableJWKSet<>(new JWKSet(rsaKey));
	}

	@Bean
	public JwtDecoder jwtDecoder(JWKSource<SecurityContext> jwkSource) {
		return OAuth2AuthorizationServerConfiguration.jwtDecoder(jwkSource);
	}

	@Bean
	public AuthorizationServerSettings authorizationServerSettings() {
		return AuthorizationServerSettings.builder()
				.issuer("http://127.0.0.1:9000")
				.build();
	}

	private static KeyPair generateRsaKey() {
		try {
			KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
			generator.initialize(2048);
			return generator.generateKeyPair();
		}
		catch (Exception ex) {
			throw new IllegalStateException(ex);
		}
	}
}
