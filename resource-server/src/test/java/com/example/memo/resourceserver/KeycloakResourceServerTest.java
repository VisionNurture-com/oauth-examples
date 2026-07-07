package com.example.memo.resourceserver;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Base64;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import dasniko.testcontainers.keycloak.KeycloakContainer;
import org.junit.jupiter.api.Test;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Article 014 — proves the Memo resource-server accepts <b>real</b> access tokens issued by a real
 * IdP. A throwaway Keycloak (26.6.3) is started via Testcontainers with the Memo realm imported;
 * the test mints genuine Keycloak JWTs (client-credentials) and calls the API.
 *
 * <p>The only thing wired to Keycloak is {@code spring.security.oauth2.resourceserver.jwt.issuer-uri}
 * (set below via {@link DynamicPropertySource}). Everything else — signature check, issuer check,
 * scope-to-authority mapping — is Spring Boot's standard OAuth2 resource server. That is the whole
 * point of the article: switching from our own authorization server to Keycloak (or Cognito) is a
 * configuration change, and a token Keycloak signed validates against the same scope rules.
 */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("keycloak")
@Testcontainers
class KeycloakResourceServerTest {

	@Container
	static final KeycloakContainer keycloak =
			new KeycloakContainer("quay.io/keycloak/keycloak:26.6.3")
					.withRealmImportFile("/memo-realm.json");

	@Autowired
	MockMvc mvc;

	private static final ObjectMapper JSON = new ObjectMapper();
	private static final HttpClient HTTP = HttpClient.newHttpClient();

	/** Point the resource-server at the Memo realm on the throwaway Keycloak. */
	@DynamicPropertySource
	static void issuerUri(DynamicPropertyRegistry registry) {
		registry.add("spring.security.oauth2.resourceserver.jwt.issuer-uri",
				() -> keycloak.getAuthServerUrl() + "/realms/memo");
	}

	@Test
	void requestWithoutTokenIsUnauthorized() throws Exception {
		this.mvc.perform(get("/api/notes"))
				.andExpect(status().isUnauthorized());
	}

	@Test
	void keycloakReadTokenCanListNotes() throws Exception {
		String token = keycloakToken("notes.read");
		this.mvc.perform(get("/api/notes").header("Authorization", "Bearer " + token))
				.andExpect(status().isOk());
	}

	@Test
	void keycloakReadTokenCannotCreateNote() throws Exception {
		String token = keycloakToken("notes.read");
		this.mvc.perform(post("/api/notes").header("Authorization", "Bearer " + token)
						.contentType(MediaType.APPLICATION_JSON)
						.content("{\"title\":\"x\",\"body\":\"y\"}"))
				.andExpect(status().isForbidden());
	}

	@Test
	void keycloakWriteTokenCanCreateNote() throws Exception {
		String token = keycloakToken("notes.write");
		this.mvc.perform(post("/api/notes").header("Authorization", "Bearer " + token)
						.contentType(MediaType.APPLICATION_JSON)
						.content("{\"title\":\"Groceries\",\"body\":\"bread\"}"))
				.andExpect(status().isCreated());
	}

	/**
	 * Guards against the two realm copies drifting: the article/compose canonical file
	 * ({@code keycloak/memo-realm.json}) must stay byte-identical to the one imported here
	 * ({@code src/test/resources/memo-realm.json}).
	 */
	@Test
	void realmImportFileMatchesCanonicalCopy() throws Exception {
		String canonical = Files.readString(Path.of("..", "keycloak", "memo-realm.json"));
		String onClasspath = new String(
				getClass().getResourceAsStream("/memo-realm.json").readAllBytes(), StandardCharsets.UTF_8);
		assertThat(onClasspath).isEqualTo(canonical);
	}

	/** Fetches a genuine Keycloak access token (client-credentials) carrying the given scope. */
	private static String keycloakToken(String scope) throws Exception {
		String tokenUrl = keycloak.getAuthServerUrl() + "/realms/memo/protocol/openid-connect/token";
		String basic = Base64.getEncoder()
				.encodeToString("memo-verify:memo-verify-secret".getBytes(StandardCharsets.UTF_8));
		String form = "grant_type=client_credentials&scope=" + scope;
		HttpRequest request = HttpRequest.newBuilder(URI.create(tokenUrl))
				.header("Authorization", "Basic " + basic)
				.header("Content-Type", "application/x-www-form-urlencoded")
				.POST(HttpRequest.BodyPublishers.ofString(form))
				.build();
		HttpResponse<String> response = HTTP.send(request, HttpResponse.BodyHandlers.ofString());
		assertThat(response.statusCode())
				.as("token endpoint response: %s", response.body())
				.isEqualTo(200);
		JsonNode body = JSON.readTree(response.body());
		// Sanity-check the granted scope really is in the token response before we rely on it.
		assertThat(body.get("scope").asText()).contains(scope);
		return body.get("access_token").asText();
	}
}
