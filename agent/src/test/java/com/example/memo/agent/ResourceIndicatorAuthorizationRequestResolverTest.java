package com.example.memo.agent;

import org.junit.jupiter.api.Test;

import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.client.registration.InMemoryClientRegistrationRepository;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Slice test for the one client-side addition of article 018: the RFC 8707 {@code resource}
 * parameter must appear on the authorization request memo-agent builds. That parameter is what makes
 * the authorization server bind the issued token's {@code aud} to the notes resource server.
 */
class ResourceIndicatorAuthorizationRequestResolverTest {

	private static final String RESOURCE = "http://127.0.0.1:8080";

	private static ClientRegistrationRepository clientRegistrations() {
		ClientRegistration memoAgent = ClientRegistration.withRegistrationId("memo-agent")
				.clientId("memo-agent")
				.clientSecret("memo-agent-secret")
				.clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
				.authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
				.redirectUri("http://127.0.0.1:8095/login/oauth2/code/memo-agent")
				.scope("openid", "notes.read")
				.authorizationUri("http://127.0.0.1:9000/oauth2/authorize")
				.tokenUri("http://127.0.0.1:9000/oauth2/token")
				.build();
		return new InMemoryClientRegistrationRepository(memoAgent);
	}

	@Test
	void addsResourceParameterToTheAuthorizationRequest() {
		ResourceIndicatorAuthorizationRequestResolver resolver =
				new ResourceIndicatorAuthorizationRequestResolver(clientRegistrations(), RESOURCE);

		MockHttpServletRequest request = new MockHttpServletRequest("GET", "/oauth2/authorization/memo-agent");
		request.setServletPath("/oauth2/authorization/memo-agent");

		OAuth2AuthorizationRequest authorizationRequest = resolver.resolve(request);

		assertThat(authorizationRequest).as("resolver matched the memo-agent registration").isNotNull();
		// RFC 8707: resource is carried as an additional parameter...
		assertThat(authorizationRequest.getAdditionalParameters())
				.containsEntry("resource", RESOURCE);
		// ...and lands on the actual redirect URL sent to /oauth2/authorize.
		assertThat(authorizationRequest.getAuthorizationRequestUri())
				.as("resource is present on the authorization URL")
				.contains("resource=");
	}

	@Test
	void returnsNullForANonMatchingRequest() {
		ResourceIndicatorAuthorizationRequestResolver resolver =
				new ResourceIndicatorAuthorizationRequestResolver(clientRegistrations(), RESOURCE);

		MockHttpServletRequest request = new MockHttpServletRequest("GET", "/not-an-authorization-request");
		request.setServletPath("/not-an-authorization-request");

		assertThat(resolver.resolve(request)).isNull();
	}
}
