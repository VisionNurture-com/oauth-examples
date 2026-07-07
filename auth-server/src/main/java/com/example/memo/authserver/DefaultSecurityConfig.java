package com.example.memo.authserver;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.crypto.factory.PasswordEncoderFactories;
import org.springframework.security.provisioning.InMemoryUserDetailsManager;
import org.springframework.security.web.SecurityFilterChain;

/**
 * Default web security: form login for the resource owner and the Memo sample users.
 *
 * <p>SG-20: sample identities are fictional (alice / bob @example.com) with fixed dev
 * passwords. Never reuse these outside local demos.
 */
@Configuration(proxyBeanMethods = false)
public class DefaultSecurityConfig {

	@Bean
	@org.springframework.core.annotation.Order(2)
	public SecurityFilterChain defaultSecurityFilterChain(HttpSecurity http) throws Exception {
		http
				.authorizeHttpRequests(authorize -> authorize
						.anyRequest().authenticated())
				.formLogin(Customizer.withDefaults());
		return http.build();
	}

	@Bean
	public UserDetailsService userDetailsService(PasswordEncoder passwordEncoder) {
		UserDetails alice = User.withUsername("alice")
				.password(passwordEncoder.encode("password"))
				.roles("USER")
				.build();
		UserDetails bob = User.withUsername("bob")
				.password(passwordEncoder.encode("password"))
				.roles("USER", "ADMIN")
				.build();
		return new InMemoryUserDetailsManager(alice, bob);
	}

	@Bean
	public PasswordEncoder passwordEncoder() {
		return PasswordEncoderFactories.createDelegatingPasswordEncoder();
	}
}
