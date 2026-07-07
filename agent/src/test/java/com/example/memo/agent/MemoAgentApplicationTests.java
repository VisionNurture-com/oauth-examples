package com.example.memo.agent;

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
 * Boots memo-agent without a running authorization server and proves the client wiring: the context
 * starts, and an unauthenticated request to the agent endpoint is sent through {@code oauth2Login()}
 * (redirect to {@code /oauth2/authorization/memo-agent}).
 *
 * <p>The end-to-end behaviour — the agent obtaining an audience-bound token and calling the notes
 * API — relies on the whole stack; the audience binding itself is verified by
 * {@link ResourceIndicatorAuthorizationRequestResolverTest} (client side) and by the auth-server /
 * resource-server tests (server side).
 */
@SpringBootTest
@AutoConfigureMockMvc
class MemoAgentApplicationTests {

	/** Explicit endpoints so the context starts offline (no discovery call to the auth-server). */
	@TestConfiguration(proxyBeanMethods = false)
	static class OfflineClientConfig {

		@Bean
		ClientRegistrationRepository clientRegistrationRepository() {
			ClientRegistration memoAgent = ClientRegistration.withRegistrationId("memo-agent")
					.clientId("memo-agent")
					.clientSecret("memo-agent-secret")
					.clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
					.authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
					.redirectUri("http://127.0.0.1:8095/login/oauth2/code/memo-agent")
					.scope("openid", "notes.read")
					.authorizationUri("http://127.0.0.1:9000/oauth2/authorize")
					.tokenUri("http://127.0.0.1:9000/oauth2/token")
					.jwkSetUri("http://127.0.0.1:9000/oauth2/jwks")
					.userInfoUri("http://127.0.0.1:9000/userinfo")
					.userNameAttributeName("sub")
					.build();
			return new InMemoryClientRegistrationRepository(memoAgent);
		}
	}

	@Autowired
	MockMvc mvc;

	@Test
	void contextLoads() {
	}

	@Test
	void unauthenticatedRequestIsSentToOAuth2Login() throws Exception {
		this.mvc.perform(get("/agent/notes"))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/oauth2/authorization/memo-agent"));
	}
}
