package com.example.memo.batch;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.oauth2.client.AuthorizedClientServiceOAuth2AuthorizedClientManager;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientProvider;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientProviderBuilder;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientService;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.web.client.RestClient;

/**
 * Wiring for the client-credentials machine-to-machine call.
 *
 * <p>The key choice for a background job is the <b>service</b>-based authorized-client manager,
 * {@link AuthorizedClientServiceOAuth2AuthorizedClientManager}. The servlet exchange filter
 * function used in a web app needs an incoming HTTP request to hang the token on; a batch has no
 * request, so it uses this manager, which stores the token in an
 * {@link OAuth2AuthorizedClientService} instead. The manager fetches the token from the token
 * endpoint on first use and reuses the cached one until it is about to expire.
 */
@Configuration(proxyBeanMethods = false)
public class BatchClientConfig {

	@Bean
	AuthorizedClientServiceOAuth2AuthorizedClientManager authorizedClientManager(
			ClientRegistrationRepository clientRegistrationRepository,
			OAuth2AuthorizedClientService authorizedClientService) {
		OAuth2AuthorizedClientProvider provider = OAuth2AuthorizedClientProviderBuilder.builder()
				.clientCredentials()   // this manager only needs the client-credentials provider
				.build();
		AuthorizedClientServiceOAuth2AuthorizedClientManager manager =
				new AuthorizedClientServiceOAuth2AuthorizedClientManager(
						clientRegistrationRepository, authorizedClientService);
		manager.setAuthorizedClientProvider(provider);
		return manager;
	}

	/** Plain HTTP client for the Memo notes API; the bearer token is attached per call. */
	@Bean
	RestClient memoApiClient(@Value("${memo.api-base}") String apiBase) {
		return RestClient.builder().baseUrl(apiBase).build();
	}
}
