package com.example.memo.authserver;

import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationGrantAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.token.JwtEncodingContext;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenCustomizer;

/**
 * Customizes the JWT access token on two axes: the resource owner's <b>roles</b> (article 017)
 * and the token's <b>audience</b> (article 018).
 *
 * <p><b>Roles (017).</b> A scope says what the <i>client app</i> may do ({@code notes.read} /
 * {@code notes.write}); a role says what the <i>user</i> may do ({@code ROLE_USER} /
 * {@code ROLE_ADMIN}). These are different axes, so the resource-server needs both. Scopes already
 * travel in the {@code scope} claim; this customizer adds a {@code roles} claim carrying the
 * authenticated user's roles. The {@code ROLE_} prefix is stripped so the claim holds plain role
 * names ({@code USER}, {@code ADMIN}); the resource-server re-applies the prefix. For the
 * client-credentials grant (e.g. {@code memo-batch}) there is no user, so the principal carries no
 * {@code ROLE_} authorities and the claim is empty — user roles never leak into a machine token.
 *
 * <p><b>Audience / RFC 8707 (018).</b> This is the one authorization-server-side addition MCP asks
 * for. When a client sends the RFC 8707 {@code resource} parameter (the canonical URI of the API it
 * intends to call), that value is written into the {@code aud} claim, binding the token to exactly
 * that resource server. A resource server then rejects any token whose {@code aud} does not include
 * itself, so a token minted for one API cannot be replayed against another. The Memo agent
 * (article 018) sends {@code resource=http://127.0.0.1:8080} for the notes API.
 *
 * <p>Spring Authorization Server allows only ONE {@link OAuth2TokenCustomizer} bean, so both
 * concerns live here. Because this demo world has a single resource server, tokens that arrive with
 * no {@code resource} parameter are bound to it by default ({@link #DEFAULT_RESOURCE}); this keeps
 * the earlier clients (memo-web / memo-portal / memo-batch / memo-device) working while still letting
 * article 018 prove audience binding — request a <i>different</i> resource and the notes server
 * rejects the token.
 *
 * <p>Where the {@code resource} parameter is read from is version-specific; see
 * {@link #resolveRequestedResource(JwtEncodingContext)}.
 *
 * <p>Roles recipe follows the Spring Authorization Server how-to
 * "Add authorities as custom claims in JWT access tokens".
 */
@Configuration(proxyBeanMethods = false)
public class AccessTokenRolesConfig {

	/**
	 * The sole resource server in this demo world (the Memo notes API). Access tokens are bound to
	 * it unless the client explicitly requests another resource via RFC 8707. Kept in sync with the
	 * resource-server's {@code memo.resource-uri}.
	 */
	static final String DEFAULT_RESOURCE = "http://127.0.0.1:8080";

	@Bean
	public OAuth2TokenCustomizer<JwtEncodingContext> jwtTokenCustomizer() {
		return (context) -> {
			// Only access tokens are customized. In particular the ID token's audience must stay the
			// client_id (OIDC), so it is left untouched.
			if (!OAuth2TokenType.ACCESS_TOKEN.equals(context.getTokenType())) {
				return;
			}

			// (017) user roles -> roles claim (empty for machine/client-credentials tokens).
			Set<String> roles = AuthorityUtils
					.authorityListToSet(context.getPrincipal().getAuthorities())
					.stream()
					.filter(authority -> authority.startsWith("ROLE_"))
					.map(authority -> authority.substring("ROLE_".length()))
					.collect(Collectors.toUnmodifiableSet());
			context.getClaims().claims((claims) -> claims.put("roles", roles));

			// (018) RFC 8707 audience binding -> aud claim.
			String resource = resolveRequestedResource(context);
			context.getClaims().audience(List.of(resource != null ? resource : DEFAULT_RESOURCE));
		};
	}

	/**
	 * Finds the RFC 8707 {@code resource} parameter for the token being issued, or {@code null} if
	 * the client did not send one.
	 *
	 * <p>RFC 8707 lets {@code resource} be sent at the authorization endpoint, the token endpoint, or
	 * both. Spring Authorization Server preserves an unknown parameter like {@code resource} as an
	 * <em>additional parameter</em>, and exactly where it surfaces at token-minting time depends on
	 * the grant:
	 * <ul>
	 * <li><b>Token request</b> — for grants where the client posts to {@code /oauth2/token} directly
	 * (client-credentials, or authorization-code when the client also repeats {@code resource} on the
	 * exchange), it rides on {@link OAuth2AuthorizationGrantAuthenticationToken#getAdditionalParameters()}
	 * of {@link JwtEncodingContext#getAuthorizationGrant()}.</li>
	 * <li><b>Authorization request</b> — for the authorization-code grant, a {@code resource} sent to
	 * {@code /oauth2/authorize} is stored on the {@link OAuth2AuthorizationRequest} and is reachable at
	 * token time via {@link JwtEncodingContext#getAuthorization()} →
	 * {@code getAttribute(OAuth2AuthorizationRequest.class.getName())} →
	 * {@link OAuth2AuthorizationRequest#getAdditionalParameters()}.</li>
	 * </ul>
	 * Both paths are checked (token request first) so the agent can bind audience by sending
	 * {@code resource} at the authorization request, the token request, or both.
	 */
	private static String resolveRequestedResource(JwtEncodingContext context) {
		// 1. resource posted to the token endpoint (client-credentials, or repeated on the exchange).
		Authentication grant = context.getAuthorizationGrant();
		if (grant instanceof OAuth2AuthorizationGrantAuthenticationToken grantToken) {
			String resource = asResource(grantToken.getAdditionalParameters().get("resource"));
			if (resource != null) {
				return resource;
			}
		}
		// 2. resource sent to the authorization endpoint and stored on the authorization request.
		OAuth2Authorization authorization = context.getAuthorization();
		if (authorization != null) {
			OAuth2AuthorizationRequest authorizationRequest =
					authorization.getAttribute(OAuth2AuthorizationRequest.class.getName());
			if (authorizationRequest != null) {
				String resource = asResource(authorizationRequest.getAdditionalParameters().get("resource"));
				if (resource != null) {
					return resource;
				}
			}
		}
		return null;
	}

	/** A single non-blank {@code resource} value, or {@code null}. (Demo: one resource per token.) */
	private static String asResource(Object value) {
		if (value instanceof String string && !string.isBlank()) {
			return string;
		}
		return null;
	}
}
