package com.example.memo.resourceserver;

import org.junit.jupiter.api.Test;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;

import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.jwt;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Verifies scope enforcement on the Memo notes API: reads need {@code notes.read},
 * writes need {@code notes.write}, and requests without a token are rejected. The delete
 * cases exercise method security ({@code @PreAuthorize}) rather than the URL rules.
 * Uses mock JWTs (no running auth-server needed).
 */
@SpringBootTest
@AutoConfigureMockMvc
class NotesApiTest {

	@Autowired
	MockMvc mvc;

	@Test
	void requestWithoutTokenIsUnauthorized() throws Exception {
		this.mvc.perform(get("/api/notes"))
				.andExpect(status().isUnauthorized());
	}

	@Test
	void readScopeCanListNotes() throws Exception {
		// Article 017: listing is now owner-filtered, so the token needs a subject (alice) and a
		// role. A user sees only their own notes; the scope still gates the read.
		this.mvc.perform(get("/api/notes")
						.with(jwt().jwt(builder -> builder.subject("alice"))
								.authorities(
										new org.springframework.security.core.authority.SimpleGrantedAuthority("SCOPE_notes.read"),
										new org.springframework.security.core.authority.SimpleGrantedAuthority("ROLE_USER"))))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$[0].title").exists())
				.andExpect(jsonPath("$[?(@.owner != 'alice')]").isEmpty());
	}

	@Test
	void readScopeCannotCreateNote() throws Exception {
		this.mvc.perform(post("/api/notes")
						.with(jwt().jwt(builder -> builder.subject("alice"))
								.authorities(new org.springframework.security.core.authority.SimpleGrantedAuthority("SCOPE_notes.read")))
						.contentType(MediaType.APPLICATION_JSON)
						.content("{\"title\":\"x\",\"body\":\"y\"}"))
				.andExpect(status().isForbidden());
	}

	@Test
	void writeScopeCanCreateNote() throws Exception {
		this.mvc.perform(post("/api/notes")
						.with(jwt().jwt(builder -> builder.subject("alice"))
								.authorities(new org.springframework.security.core.authority.SimpleGrantedAuthority("SCOPE_notes.write")))
						.contentType(MediaType.APPLICATION_JSON)
						.content("{\"title\":\"Groceries\",\"body\":\"bread\"}"))
				.andExpect(status().isCreated())
				.andExpect(jsonPath("$.owner").value("alice"))
				.andExpect(jsonPath("$.title").value("Groceries"));
	}

	@Test
	void writeScopeCanDeleteNote() throws Exception {
		this.mvc.perform(delete("/api/notes/1")
						.with(jwt().authorities(new org.springframework.security.core.authority.SimpleGrantedAuthority("SCOPE_notes.write"))))
				.andExpect(status().isNoContent());
	}

	@Test
	void readScopeCannotDeleteNote() throws Exception {
		// Authenticated with a read token, but @PreAuthorize on delete() requires notes.write.
		this.mvc.perform(delete("/api/notes/1")
						.with(jwt().authorities(new org.springframework.security.core.authority.SimpleGrantedAuthority("SCOPE_notes.read"))))
				.andExpect(status().isForbidden());
	}
}
