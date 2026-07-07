package com.example.memo.resourceserver;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Profile;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.SecurityFilterChain;

/**
 * Article 014 — the same Memo resource server, pointed at a real IdP.
 *
 * <p>In articles 007–012 Memo talked to our own Spring Authorization Server. To trust a real IdP
 * instead (Keycloak, or AWS Cognito), the code does not change: you set one property,
 * {@code spring.security.oauth2.resourceserver.jwt.issuer-uri}, to the IdP's issuer. Spring Boot
 * then fetches the IdP's OpenID discovery document ({@code /.well-known/openid-configuration}),
 * builds a {@code JwtDecoder} that downloads the signing keys from the published {@code jwks_uri},
 * and validates every access token's signature, expiry <b>and issuer</b> automatically.
 *
 * <p>This configuration keeps the same scope rules as {@link SecurityConfig} (GET needs
 * {@code notes.read}, POST needs {@code notes.write}, delete is gated by {@code @PreAuthorize}),
 * but drops the article-012 opaque-token machinery: a managed IdP issues JWTs, so a single standard
 * {@code .jwt()} resource server is all we need. It is selected by the {@code keycloak} profile.
 */
@Configuration(proxyBeanMethods = false)
@EnableMethodSecurity
@Profile("keycloak")
public class KeycloakResourceServerConfig {

	@Bean
	public SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
		http
				.authorizeHttpRequests(authorize -> authorize
						.requestMatchers(HttpMethod.GET, "/api/notes/**").hasAuthority("SCOPE_notes.read")
						.requestMatchers(HttpMethod.POST, "/api/notes/**").hasAuthority("SCOPE_notes.write")
						.anyRequest().authenticated())
				// Standard JWT resource server. The JwtDecoder is auto-configured from issuer-uri:
				// it reads the IdP's discovery document, validates the signature against the IdP's
				// JWKS, and checks the issuer and expiry. Swapping Keycloak for Cognito is a config
				// change (a different issuer-uri), not a code change.
				.oauth2ResourceServer(oauth2 -> oauth2.jwt(Customizer.withDefaults()))
				.sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
				.csrf(csrf -> csrf.disable());
		return http.build();
	}
}
