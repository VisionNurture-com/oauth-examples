package com.example.memo.portal;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.oauth2.client.oidc.web.logout.OidcClientInitiatedLogoutSuccessHandler;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.logout.LogoutSuccessHandler;

/**
 * All it takes to turn memo-portal into a full OAuth2 client: require authentication and
 * enable {@code oauth2Login()}.
 *
 * <p>Spring Security then runs the whole authorization-code flow that article 008 wrote by
 * hand in the Next.js client — redirect to the authorization server, handle the callback,
 * exchange the code for tokens, and establish the login session. The client details live in
 * {@code application.yml} ({@code spring.security.oauth2.client.*}).
 *
 * <p>Article 012 adds RP-Initiated Logout: {@code logout()} is wired with an
 * {@link OidcClientInitiatedLogoutSuccessHandler} so signing out of memo-portal also ends the
 * shared session at the authorization server. That is the difference between a local logout
 * (this app only) and a global one (the SSO partner memo-web must authenticate again).
 */
@Configuration(proxyBeanMethods = false)
public class SecurityConfig {

	@Bean
	public SecurityFilterChain securityFilterChain(HttpSecurity http,
			ClientRegistrationRepository clientRegistrationRepository) throws Exception {
		http
				.authorizeHttpRequests(authorize -> authorize
						.anyRequest().authenticated())
				.oauth2Login(Customizer.withDefaults())
				// RP-Initiated Logout: clear the local session, then send the browser on to the
				// authorization server's end_session_endpoint to end the shared session too.
				.logout(logout -> logout
						.logoutSuccessHandler(oidcLogoutSuccessHandler(clientRegistrationRepository)));
		return http.build();
	}

	/**
	 * After the local logout, redirect the browser to the authorization server's
	 * end_session_endpoint (discovered from the provider metadata) with an {@code id_token_hint}.
	 * The AS ends its session and redirects back to {@code post_logout_redirect_uri} — which
	 * must be registered for this client on the AS side.
	 */
	private LogoutSuccessHandler oidcLogoutSuccessHandler(ClientRegistrationRepository clients) {
		OidcClientInitiatedLogoutSuccessHandler handler =
				new OidcClientInitiatedLogoutSuccessHandler(clients);
		handler.setPostLogoutRedirectUri("http://127.0.0.1:8090");
		return handler;
	}
}
