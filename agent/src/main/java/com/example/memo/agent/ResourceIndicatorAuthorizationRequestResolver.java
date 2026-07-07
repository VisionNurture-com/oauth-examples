package com.example.memo.agent;

import java.util.function.Consumer;

import jakarta.servlet.http.HttpServletRequest;

import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.client.web.DefaultOAuth2AuthorizationRequestResolver;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizationRequestResolver;
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;

/**
 * Adds the RFC 8707 {@code resource} parameter to every authorization request (article 018).
 *
 * <p>This is the entire client-side cost of MCP audience binding: wrap Spring's default resolver and
 * append {@code resource=<notes API canonical URI>} to the request that goes to
 * {@code /oauth2/authorize}. The authorization server then stamps that value into the access token's
 * {@code aud}, so the token memo-agent receives can only be used against the notes resource server.
 *
 * <p>Everything else about the flow is the ordinary authorization-code + PKCE dance that
 * {@code oauth2Login()} already performs; memo-agent is not a special "MCP client", just an OAuth 2.1
 * client that names the resource it intends to call.
 */
public final class ResourceIndicatorAuthorizationRequestResolver implements OAuth2AuthorizationRequestResolver {

	private final DefaultOAuth2AuthorizationRequestResolver delegate;

	public ResourceIndicatorAuthorizationRequestResolver(
			ClientRegistrationRepository clientRegistrationRepository, String resource) {
		this.delegate = new DefaultOAuth2AuthorizationRequestResolver(
				clientRegistrationRepository,
				DefaultOAuth2AuthorizationRequestResolver.DEFAULT_AUTHORIZATION_REQUEST_BASE_URI);
		// RFC 8707 §2: resource is a query parameter on the authorization request.
		Consumer<OAuth2AuthorizationRequest.Builder> resourceIndicator = builder ->
				builder.additionalParameters(params -> params.put("resource", resource));
		this.delegate.setAuthorizationRequestCustomizer(resourceIndicator);
	}

	@Override
	public OAuth2AuthorizationRequest resolve(HttpServletRequest request) {
		return this.delegate.resolve(request);
	}

	@Override
	public OAuth2AuthorizationRequest resolve(HttpServletRequest request, String clientRegistrationId) {
		return this.delegate.resolve(request, clientRegistrationId);
	}
}
