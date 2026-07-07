package com.example.memo.batch;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Article 015 — verifies the real Spring OAuth2 client wiring of memo-batch: it runs the
 * client-credentials grant against a token endpoint and attaches the resulting bearer token to
 * the notes API call, with no user or request context anywhere.
 *
 * <p>Both the token endpoint and the notes API are stubbed with the JDK {@link HttpServer}, so the
 * test is self-contained (no running auth-server / resource-server) yet exercises the genuine
 * {@link BatchClientConfig} beans. The stub records what it received so the test can assert the
 * grant type sent to the token endpoint and the bearer token forwarded to the API — the real end
 * to end (against the live servers) is covered by {@code flows/client-credentials.sh}.
 */
@SpringBootTest
@ActiveProfiles("test")
class MemoAggregatorTest {

	private static HttpServer server;
	private static final Map<String, String> received = new ConcurrentHashMap<>();
	private static final String STUB_TOKEN = "stub-access-token-notes-read";

	@BeforeAll
	static void startStub() throws IOException {
		server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);

		// Token endpoint: record the grant sent, then return an OAuth2 token response.
		server.createContext("/oauth2/token", exchange -> {
			String body = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
			received.put("tokenRequestBody", body);
			received.put("tokenAuthHeader", String.valueOf(exchange.getRequestHeaders().getFirst("Authorization")));
			String json = "{\"access_token\":\"" + STUB_TOKEN + "\",\"token_type\":\"Bearer\","
					+ "\"expires_in\":3600,\"scope\":\"notes.read\"}";
			respond(exchange, 200, json);
		});

		// Notes API: record the bearer token sent, then return two notes (alice x2, bob x1).
		server.createContext("/api/notes", exchange -> {
			received.put("apiAuthHeader", String.valueOf(exchange.getRequestHeaders().getFirst("Authorization")));
			String json = "[{\"id\":1,\"owner\":\"alice\",\"title\":\"Groceries\",\"body\":\"bread\"},"
					+ "{\"id\":2,\"owner\":\"bob\",\"title\":\"Ideas\",\"body\":\"oauth\"},"
					+ "{\"id\":3,\"owner\":\"alice\",\"title\":\"Todo\",\"body\":\"ship\"}]";
			respond(exchange, 200, json);
		});

		server.start();
	}

	@AfterAll
	static void stopStub() {
		server.stop(0);
	}

	@DynamicPropertySource
	static void stubEndpoints(DynamicPropertyRegistry registry) {
		String base = "http://127.0.0.1:" + server.getAddress().getPort();
		registry.add("spring.security.oauth2.client.provider.memo-auth-server.token-uri", () -> base + "/oauth2/token");
		registry.add("memo.api-base", () -> base);
	}

	@Autowired
	MemoAggregator aggregator;

	@Test
	void aggregatesNotesPerOwnerUsingAClientCredentialsToken() {
		Map<String, Long> byOwner = aggregator.notesPerOwner();

		// The batch parsed the notes and grouped them by owner.
		assertThat(byOwner).containsEntry("alice", 2L).containsEntry("bob", 1L);

		// It obtained the token with the client-credentials grant (no authorization code, no user).
		assertThat(received.get("tokenRequestBody")).contains("grant_type=client_credentials");
		// It authenticated to the token endpoint as a confidential client (HTTP Basic).
		assertThat(received.get("tokenAuthHeader")).startsWith("Basic ");
		// It forwarded exactly that token as a bearer credential to the notes API.
		assertThat(received.get("apiAuthHeader")).isEqualTo("Bearer " + STUB_TOKEN);
	}

	private static void respond(HttpExchange exchange, int status, String body) throws IOException {
		byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
		exchange.getResponseHeaders().set("Content-Type", "application/json");
		exchange.sendResponseHeaders(status, bytes.length);
		try (OutputStream out = exchange.getResponseBody()) {
			out.write(bytes);
		}
	}
}
