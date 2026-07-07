package com.example.memo.resourceserver;

import java.util.ArrayList;
import java.util.Collection;

import jakarta.servlet.http.HttpServletRequest;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Profile;
import org.springframework.http.HttpMethod;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.AuthenticationManagerResolver;
import org.springframework.security.authentication.ProviderManager;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtValidators;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationConverter;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationProvider;
import org.springframework.security.oauth2.server.resource.authentication.JwtGrantedAuthoritiesConverter;
import org.springframework.security.oauth2.server.resource.authentication.OpaqueTokenAuthenticationProvider;
import org.springframework.security.oauth2.server.resource.introspection.SpringOpaqueTokenIntrospector;
import org.springframework.security.oauth2.server.resource.web.BearerTokenResolver;
import org.springframework.security.oauth2.server.resource.web.DefaultBearerTokenResolver;
import org.springframework.security.web.SecurityFilterChain;

/**
 * Resource-server security: every request needs a valid access token, and the Memo endpoints
 * require the matching scope. The {@code scope} claim maps to {@code SCOPE_*} authorities.
 *
 * <p>URL rules gate reads/writes at the endpoint level. {@code @EnableMethodSecurity} additionally
 * turns on {@code @PreAuthorize} / {@code @PostAuthorize} / {@code @PostFilter} so handler methods
 * can enforce roles and ownership — see {@link NotesController}.
 *
 * <p>Article 017 adds a second authority axis. Scopes (client permissions) map to {@code SCOPE_*};
 * the {@link #jwtAuthenticationConverter() converter} also reads the {@code roles} claim (user
 * permissions, added by the authorization server) and maps it to {@code ROLE_*}, so
 * {@code hasRole('ADMIN')} works alongside {@code hasAuthority('SCOPE_notes.read')}.
 *
 * <p>Article 012 makes this server accept <b>both</b> token formats. A JWT is validated locally
 * (signature + exp); an opaque token is validated by calling the authorization server's
 * introspection endpoint. The {@link AuthenticationManagerResolver} picks the right validator per
 * request by looking at the token shape. This split is exactly why an opaque token can be revoked
 * instantly (introspection reports {@code active:false}) while a JWT stays valid until it expires
 * (local validation never asks the authorization server).
 *
 * <p>Article 018 makes this server an MCP server — which is just an OAuth 2.1 resource server. It
 * adds RFC 8707 audience validation (a token's {@code aud} must include this server, see
 * {@link #jwtDecoder}) and RFC 9728 discovery (Spring Security 7.1's native Protected Resource
 * Metadata endpoint plus the {@code resource_metadata} link it adds to the {@code 401} challenge,
 * configured in {@link #securityFilterChain}). The scope/role/ownership rules from article 017 are
 * unchanged.
 *
 * <p>Article 014 adds a second way to run this server: pointed at a real IdP (Keycloak / AWS
 * Cognito) via the standard {@code issuer-uri}. That path lives in {@link KeycloakResourceServerConfig}
 * and is selected by the {@code keycloak} profile, so this dual-token configuration is disabled when
 * the {@code keycloak} profile is active ({@code @Profile("!keycloak")}).
 */
@Configuration(proxyBeanMethods = false)
@EnableMethodSecurity
@Profile("!keycloak")
public class SecurityConfig {

	@Bean
	public SecurityFilterChain securityFilterChain(HttpSecurity http,
			AuthenticationManagerResolver<HttpServletRequest> tokenAuthenticationManagerResolver,
			@Value("${memo.resource-uri}") String resourceUri,
			@Value("${memo.authorization-server}") String authorizationServer) throws Exception {
		http
				.authorizeHttpRequests(authorize -> authorize
						// Article 018 — RFC 9728 Protected Resource Metadata must be readable WITHOUT a
						// token: a client fetches it precisely when it does not yet have one. (Spring
						// Security's metadata filter also short-circuits this path, but the rule keeps the
						// intent explicit.)
						.requestMatchers(HttpMethod.GET, "/.well-known/oauth-protected-resource").permitAll()
						.requestMatchers(HttpMethod.GET, "/api/notes/**").hasAuthority("SCOPE_notes.read")
						// Admin view: the client still needs the read scope; the ADMIN role is then
						// enforced by method security (@PreAuthorize) in NotesController#listAll.
						.requestMatchers(HttpMethod.GET, "/api/admin/**").hasAuthority("SCOPE_notes.read")
						.requestMatchers(HttpMethod.POST, "/api/notes/**").hasAuthority("SCOPE_notes.write")
						.anyRequest().authenticated())
				// One resource server, two ways to validate a bearer token — resolved per request.
				// Article 018 — on a missing/invalid token, answer 401 with a WWW-Authenticate challenge
				// that carries the RFC 9728 resource_metadata link (MCP discovery).
				.oauth2ResourceServer(oauth2 -> oauth2
						.authenticationManagerResolver(tokenAuthenticationManagerResolver)
						// Article 018 — RFC 9728 discovery. Spring Security 7.1 serves the Protected
						// Resource Metadata document natively at /.well-known/oauth-protected-resource AND
						// appends resource_metadata="..." to the 401 WWW-Authenticate challenge, so an MCP
						// client can bootstrap the whole OAuth flow from a single 401. Here we publish this
						// API's canonical id, the authorization server that issues its tokens, and the
						// scopes it understands. (The default would derive "resource" from the request URL
						// and omit the authorization server, so we set them explicitly. bearer_methods
						// already defaults to ["header"].)
						.protectedResourceMetadata(metadata -> metadata
								.protectedResourceMetadataCustomizer(builder -> builder
										.resource(resourceUri)
										.authorizationServer(authorizationServer)
										.scope("notes.read")
										.scope("notes.write")
										.tlsClientCertificateBoundAccessTokens(false))))
				// Stateless token API: no session, CSRF not applicable.
				.sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
				.csrf(csrf -> csrf.disable());
		return http.build();
	}

	/**
	 * Routes each request to the JWT validator or the opaque-token (introspection) validator by
	 * inspecting the bearer token: a JWT is three dot-separated Base64URL parts, an opaque token
	 * is not. Returning a different {@link AuthenticationManager} per request is the supported way
	 * to accept both formats on one resource server.
	 */
	@Bean
	AuthenticationManagerResolver<HttpServletRequest> tokenAuthenticationManagerResolver(
			JwtDecoder jwtDecoder, SpringOpaqueTokenIntrospector opaqueTokenIntrospector,
			JwtAuthenticationConverter jwtAuthenticationConverter) {
		BearerTokenResolver bearerTokenResolver = new DefaultBearerTokenResolver();
		// The converter turns both scope and roles claims into authorities (article 017).
		JwtAuthenticationProvider jwtProvider = new JwtAuthenticationProvider(jwtDecoder);
		jwtProvider.setJwtAuthenticationConverter(jwtAuthenticationConverter);
		AuthenticationManager jwtManager = new ProviderManager(jwtProvider);
		AuthenticationManager opaqueManager =
				new ProviderManager(new OpaqueTokenAuthenticationProvider(opaqueTokenIntrospector));
		return request -> isJwt(bearerTokenResolver.resolve(request)) ? jwtManager : opaqueManager;
	}

	/**
	 * Maps a validated JWT to authorities on two axes (article 017):
	 * <ul>
	 * <li>the {@code scope} claim to {@code SCOPE_*} — what the client app may do (the default);</li>
	 * <li>the {@code roles} claim to {@code ROLE_*} — what the user may do, so {@code hasRole('ADMIN')}
	 * and {@code hasRole('USER')} work in method security.</li>
	 * </ul>
	 * The {@code roles} claim is added to the access token by the authorization server for user
	 * flows; for client-credentials tokens it is empty, so machine clients get scopes only.
	 */
	@Bean
	JwtAuthenticationConverter jwtAuthenticationConverter() {
		JwtGrantedAuthoritiesConverter scopeAuthorities = new JwtGrantedAuthoritiesConverter();
		// (default claim "scope"/"scp", default prefix "SCOPE_")

		JwtGrantedAuthoritiesConverter roleAuthorities = new JwtGrantedAuthoritiesConverter();
		roleAuthorities.setAuthoritiesClaimName("roles");
		roleAuthorities.setAuthorityPrefix("ROLE_");

		JwtAuthenticationConverter converter = new JwtAuthenticationConverter();
		converter.setJwtGrantedAuthoritiesConverter(jwt -> {
			Collection<GrantedAuthority> authorities = new ArrayList<>(scopeAuthorities.convert(jwt));
			authorities.addAll(roleAuthorities.convert(jwt));
			return authorities;
		});
		return converter;
	}

	/** A JWT is three Base64URL parts separated by dots (header.payload.signature). */
	private static boolean isJwt(String token) {
		return token != null && token.chars().filter(c -> c == '.').count() == 2;
	}

	/**
	 * Local JWT validation: fetches the JWKS lazily (no eager call at startup).
	 *
	 * <p>Article 018 adds RFC 8707 audience validation. Alongside the default validators (expiry, and
	 * the signature the decoder checks), an {@link AudienceValidator} requires every token's
	 * {@code aud} to include this server's canonical URI ({@code memo.resource-uri}), so a token
	 * minted for another API is rejected with {@code 401 invalid_token}.
	 */
	@Bean
	JwtDecoder jwtDecoder(@Value("${memo.jwk-set-uri}") String jwkSetUri,
			@Value("${memo.resource-uri}") String resourceUri) {
		NimbusJwtDecoder decoder = NimbusJwtDecoder.withJwkSetUri(jwkSetUri).build();
		decoder.setJwtValidator(new DelegatingOAuth2TokenValidator<Jwt>(
				JwtValidators.createDefault(), new AudienceValidator(resourceUri)));
		return decoder;
	}

	/**
	 * Opaque-token validation: calls the authorization server's introspection endpoint on every
	 * request, authenticating as a registered client. Because it asks the AS each time, a revoked
	 * token is rejected immediately.
	 */
	@Bean
	SpringOpaqueTokenIntrospector opaqueTokenIntrospector(
			@Value("${memo.introspection-uri}") String introspectionUri,
			@Value("${memo.introspection-client-id}") String clientId,
			@Value("${memo.introspection-client-secret}") String clientSecret) {
		return new SpringOpaqueTokenIntrospector(introspectionUri, clientId, clientSecret);
	}
}
