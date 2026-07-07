package com.example.memo.agent;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.oauth2.client.endpoint.OAuth2AccessTokenResponseClient;
import org.springframework.security.oauth2.client.endpoint.OAuth2AuthorizationCodeGrantRequest;
import org.springframework.security.oauth2.client.endpoint.RestClientAuthorizationCodeTokenResponseClient;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.util.MultiValueMap;

/**
 * memo-agent security: a plain {@code oauth2Login()} client (like memo-portal, article 010) plus the
 * two RFC 8707 touch-points that bind the issued token to the notes resource server (article 018).
 *
 * <p><b>Authorization request.</b> A {@link ResourceIndicatorAuthorizationRequestResolver} appends
 * {@code resource=<notes API>} to the redirect to {@code /oauth2/authorize}. This alone is enough for
 * this Spring Authorization Server to write {@code aud} (it stores the parameter on the authorization
 * request and reads it back at token time).
 *
 * <p><b>Token request.</b> For full RFC 8707 conformance the {@code resource} is <em>also</em> sent on
 * the {@code /oauth2/token} exchange, via a parameters converter on the access-token response client.
 * Either place is sufficient here; sending both mirrors the spec, which allows {@code resource} at the
 * authorization endpoint, the token endpoint, or both.
 *
 * <p>No Spring AI, no MCP starter — the authorization-code + PKCE flow is Spring Security's default,
 * so the OAuth mechanics stay visible.
 */
@Configuration(proxyBeanMethods = false)
public class SecurityConfig {

	@Bean
	public SecurityFilterChain securityFilterChain(HttpSecurity http,
			ClientRegistrationRepository clientRegistrationRepository,
			OAuth2AccessTokenResponseClient<OAuth2AuthorizationCodeGrantRequest> accessTokenResponseClient,
			@Value("${memo.resource-uri}") String resourceUri) throws Exception {
		http
				.authorizeHttpRequests(authorize -> authorize
						.anyRequest().authenticated())
				.oauth2Login(oauth2 -> oauth2
						// (018) send the RFC 8707 resource on the authorization request.
						.authorizationEndpoint(authorization -> authorization
								.authorizationRequestResolver(new ResourceIndicatorAuthorizationRequestResolver(
										clientRegistrationRepository, resourceUri)))
						// (018) and on the token request.
						.tokenEndpoint(token -> token
								.accessTokenResponseClient(accessTokenResponseClient)));
		return http.build();
	}

	/**
	 * The access-token response client for the authorization-code exchange, with the RFC 8707
	 * {@code resource} added to the token request form so {@code /oauth2/token} also carries it.
	 */
	@Bean
	public OAuth2AccessTokenResponseClient<OAuth2AuthorizationCodeGrantRequest> accessTokenResponseClient(
			@Value("${memo.resource-uri}") String resourceUri) {
		RestClientAuthorizationCodeTokenResponseClient client =
				new RestClientAuthorizationCodeTokenResponseClient();
		client.addParametersConverter(grantRequest -> {
			MultiValueMap<String, String> parameters = new LinkedMultiValueMap<>();
			parameters.add("resource", resourceUri);
			return parameters;
		});
		return client;
	}
}
