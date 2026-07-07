package com.example.memo.resourceserver;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.time.Instant;
import java.util.Date;
import java.util.List;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import org.junit.jupiter.api.Test;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Primary;
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtValidators;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.test.web.servlet.MockMvc;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Article 018 — verifies that the Memo resource server behaves as an MCP server, i.e. an OAuth 2.1
 * resource server with the two MCP additions: RFC 9728 discovery and RFC 8707 audience binding.
 *
 * <p>Audience rejection is exercised with <b>real signed tokens</b> (not the {@code jwt()}
 * post-processor, which bypasses the decoder), so the whole chain runs: signature check → default
 * validators → {@link AudienceValidator} → authorization. A test key backs a {@code @Primary}
 * {@link JwtDecoder} that keeps the production {@code aud} validator but trusts locally-signed
 * tokens, letting a correctly-bound token reach {@code 200} and a wrong-audience token be rejected
 * with {@code 401} — with no auth-server running.
 */
@SpringBootTest
@AutoConfigureMockMvc
class McpResourceServerTest {

	private static final String CANONICAL_URI = "http://127.0.0.1:8080";
	private static final String WRONG_URI = "http://127.0.0.1:9999";

	private static final KeyPair KEY_PAIR = generateRsaKey();

	@Autowired
	MockMvc mvc;

	// --- RFC 9728: Protected Resource Metadata discovery --------------------

	@Test
	void protectedResourceMetadataIsPublicAndDescribesTheServer() throws Exception {
		this.mvc.perform(get("/.well-known/oauth-protected-resource"))   // no token
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.resource").value(CANONICAL_URI))
				.andExpect(jsonPath("$.authorization_servers[0]").value("http://127.0.0.1:9000"))
				.andExpect(jsonPath("$.scopes_supported").isArray())
				.andExpect(jsonPath("$.scopes_supported[?(@ == 'notes.read')]").isNotEmpty())
				.andExpect(jsonPath("$.scopes_supported[?(@ == 'notes.write')]").isNotEmpty())
				.andExpect(jsonPath("$.bearer_methods_supported[0]").value("header"));
	}

	@Test
	void missingTokenReturns401WithResourceMetadataChallenge() throws Exception {
		// RFC 9728 §5.1 — the challenge points the client at the metadata document. Spring Security
		// derives the link from the request host (so it is http://localhost/... under MockMvc and the
		// real canonical host in production), hence we assert the path, not the exact host.
		this.mvc.perform(get("/api/notes"))
				.andExpect(status().isUnauthorized())
				.andExpect(header().string("WWW-Authenticate", org.hamcrest.Matchers.allOf(
						org.hamcrest.Matchers.startsWith("Bearer"),
						org.hamcrest.Matchers.containsString("resource_metadata=\""),
						org.hamcrest.Matchers.containsString("/.well-known/oauth-protected-resource\""))));
	}

	// --- RFC 8707: audience binding, end-to-end through the decoder ----------

	@Test
	void tokenBoundToThisResourceIsAccepted() throws Exception {
		String token = signedToken(CANONICAL_URI);   // aud includes this server
		this.mvc.perform(get("/api/notes").header("Authorization", "Bearer " + token))
				.andExpect(status().isOk());
	}

	@Test
	void tokenBoundToAnotherResourceIsRejected() throws Exception {
		String token = signedToken(WRONG_URI);        // aud is some other API
		this.mvc.perform(get("/api/notes").header("Authorization", "Bearer " + token))
				.andExpect(status().isUnauthorized())
				.andExpect(header().string("WWW-Authenticate",
						org.hamcrest.Matchers.containsString("error=\"invalid_token\"")));
	}

	// --- AudienceValidator in isolation -------------------------------------

	@Test
	void audienceValidatorAcceptsMatchingAudienceAndRejectsOthers() {
		AudienceValidator validator = new AudienceValidator(CANONICAL_URI);

		assertThat(validator.validate(jwtWithAudience(CANONICAL_URI)).hasErrors())
				.as("matching aud passes").isFalse();
		assertThat(validator.validate(jwtWithAudience(WRONG_URI)).hasErrors())
				.as("wrong aud fails").isTrue();
		assertThat(validator.validate(jwtWithAudience(null)).hasErrors())
				.as("missing aud fails").isTrue();
	}

	// --- helpers ------------------------------------------------------------

	/** A minimal decoded {@link Jwt} carrying (or omitting) an audience, for the unit assertions. */
	private static Jwt jwtWithAudience(String audience) {
		Jwt.Builder builder = Jwt.withTokenValue("token")
				.header("alg", "RS256")
				.subject("alice")
				.issuedAt(Instant.now())
				.expiresAt(Instant.now().plusSeconds(300));
		if (audience != null) {
			builder.audience(List.of(audience));
		}
		return builder.build();
	}

	/** A real RS256-signed access token bound to {@code audience}, verifiable by the test decoder. */
	private static String signedToken(String audience) throws Exception {
		JWTClaimsSet claims = new JWTClaimsSet.Builder()
				.subject("alice")
				.audience(audience)
				.claim("scope", "notes.read")
				.issueTime(new Date())
				.expirationTime(Date.from(Instant.now().plusSeconds(300)))
				.build();
		SignedJWT jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).build(), claims);
		jwt.sign(new RSASSASigner((RSAPrivateKey) KEY_PAIR.getPrivate()));
		return jwt.serialize();
	}

	private static KeyPair generateRsaKey() {
		try {
			KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
			generator.initialize(2048);
			return generator.generateKeyPair();
		}
		catch (Exception ex) {
			throw new IllegalStateException(ex);
		}
	}

	/**
	 * Trusts the test's own signing key so real tokens can be minted in-process, while keeping the
	 * production RFC 8707 {@link AudienceValidator} (plus the default expiry/signature checks). This
	 * is a {@code @Primary} override of the {@code jwtDecoder} bean — the JWKS-backed production
	 * decoder cannot verify these local signatures without a running auth-server.
	 */
	@TestConfiguration(proxyBeanMethods = false)
	static class TestDecoderConfig {

		@Bean
		@Primary
		JwtDecoder testJwtDecoder(@Value("${memo.resource-uri}") String resourceUri) {
			NimbusJwtDecoder decoder = NimbusJwtDecoder
					.withPublicKey((RSAPublicKey) KEY_PAIR.getPublic())
					.build();
			decoder.setJwtValidator(new DelegatingOAuth2TokenValidator<>(
					JwtValidators.createDefault(), new AudienceValidator(resourceUri)));
			return decoder;
		}
	}
}
