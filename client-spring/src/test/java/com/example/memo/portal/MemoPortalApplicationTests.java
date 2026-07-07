package com.example.memo.portal;

import org.junit.jupiter.api.Test;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Bean;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.client.registration.InMemoryClientRegistrationRepository;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.test.web.servlet.MockMvc;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Boots memo-portal without a running authorization server and proves the two things that
 * matter for the client wiring: the context starts, and an unauthenticated request is sent
 * to {@code oauth2Login()} (the redirect to {@code /oauth2/authorization/memo-portal}).
 *
 * <p>The end-to-end SSO behaviour across memo-portal + memo-web is verified by the Playwright
 * test ({@code e2e/tests/sso.spec.ts}), which runs the real authorization server.
 */
@SpringBootTest
@AutoConfigureMockMvc
class MemoPortalApplicationTests {

	/**
	 * Registers the client with <b>explicit</b> endpoints so the test context starts offline
	 * (no discovery call to the auth-server). Defining this bean makes Spring back off from
	 * building the registry out of {@code issuer-uri} in application.yml. Runtime still uses
	 * {@code issuer-uri}; this override is test-only.
	 */
	@TestConfiguration(proxyBeanMethods = false)
	static class OfflineClientConfig {

		@Bean
		ClientRegistrationRepository clientRegistrationRepository() {
			ClientRegistration memoPortal = ClientRegistration.withRegistrationId("memo-portal")
					.clientId("memo-portal")
					.clientSecret("memo-portal-secret")
					.clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
					.authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
					.redirectUri("http://127.0.0.1:8090/login/oauth2/code/memo-portal")
					.scope("openid", "profile", "notes.read", "notes.write")
					.authorizationUri("http://127.0.0.1:9000/oauth2/authorize")
					.tokenUri("http://127.0.0.1:9000/oauth2/token")
					.jwkSetUri("http://127.0.0.1:9000/oauth2/jwks")
					.userInfoUri("http://127.0.0.1:9000/userinfo")
					.userNameAttributeName("sub")
					.build();
			return new InMemoryClientRegistrationRepository(memoPortal);
		}
	}

	@Autowired
	MockMvc mvc;

	@Test
	void contextLoads() {
	}

	@Test
	void unauthenticatedRequestIsSentToOAuth2Login() throws Exception {
		this.mvc.perform(get("/"))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/oauth2/authorization/memo-portal"));
	}
}
