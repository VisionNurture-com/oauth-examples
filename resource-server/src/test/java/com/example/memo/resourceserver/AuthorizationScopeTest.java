package com.example.memo.resourceserver;

import java.time.Instant;
import java.util.List;

import org.junit.jupiter.api.Test;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationConverter;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.RequestPostProcessor;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.jwt;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Verifies the three authorization layers of article 017 on the Memo notes API:
 * <ul>
 * <li><b>scope</b> — the client permission ({@code SCOPE_notes.read}), enforced for every read;</li>
 * <li><b>role (RBAC)</b> — the user permission ({@code ROLE_ADMIN}), gating the admin-only view;</li>
 * <li><b>ownership</b> — whose data it is, so a user only sees/reads their own notes.</li>
 * </ul>
 *
 * <p>Sample data (SG-20): notes 2 is alice's, note 3 is bob's (note 1 may be mutated by other
 * tests sharing the context, so these cases use the stable ids and owner-based assertions).
 * Mock JWTs supply the scope and role authorities directly.
 */
@SpringBootTest
@AutoConfigureMockMvc
class AuthorizationScopeTest {

	@Autowired
	MockMvc mvc;

	@Autowired
	JwtAuthenticationConverter jwtAuthenticationConverter;

	/** A regular user: read scope + USER role, subject alice. */
	private static RequestPostProcessor alice() {
		return jwt().jwt(builder -> builder.subject("alice"))
				.authorities(new SimpleGrantedAuthority("SCOPE_notes.read"),
						new SimpleGrantedAuthority("ROLE_USER"));
	}

	/** An admin: read scope + ADMIN role, subject bob. */
	private static RequestPostProcessor bobAdmin() {
		return jwt().jwt(builder -> builder.subject("bob"))
				.authorities(new SimpleGrantedAuthority("SCOPE_notes.read"),
						new SimpleGrantedAuthority("ROLE_ADMIN"));
	}

	// --- ownership: the list is filtered to the caller's own notes (@PostFilter) ---

	@Test
	void userSeesOnlyOwnNotes() throws Exception {
		this.mvc.perform(get("/api/notes").with(alice()))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$[?(@.owner == 'alice')]").isNotEmpty())
				.andExpect(jsonPath("$[?(@.owner != 'alice')]").isEmpty());
	}

	@Test
	void adminSeesEveryonesNotesWhenListing() throws Exception {
		this.mvc.perform(get("/api/notes").with(bobAdmin()))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$[?(@.owner == 'alice')]").isNotEmpty())
				.andExpect(jsonPath("$[?(@.owner == 'bob')]").isNotEmpty());
	}

	// --- ownership: a single note is guarded by @PostAuthorize ---

	@Test
	void userCanGetOwnNote() throws Exception {
		this.mvc.perform(get("/api/notes/2").with(alice()))   // note 2 belongs to alice
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.owner").value("alice"));
	}

	@Test
	void userCannotGetOthersNote() throws Exception {
		this.mvc.perform(get("/api/notes/3").with(alice()))   // note 3 belongs to bob
				.andExpect(status().isForbidden());
	}

	@Test
	void adminCanGetAnyNote() throws Exception {
		this.mvc.perform(get("/api/notes/3").with(bobAdmin()))   // admin may read bob's note
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.owner").value("bob"));
	}

	// --- role (RBAC): the admin-only view requires ROLE_ADMIN (hasRole) ---

	@Test
	void adminViewRejectsRegularUser() throws Exception {
		// alice holds the read scope but not the ADMIN role.
		this.mvc.perform(get("/api/admin/notes").with(alice()))
				.andExpect(status().isForbidden());
	}

	@Test
	void adminViewAllowsAdmin() throws Exception {
		this.mvc.perform(get("/api/admin/notes").with(bobAdmin()))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$[?(@.owner == 'alice')]").isNotEmpty())
				.andExpect(jsonPath("$[?(@.owner == 'bob')]").isNotEmpty());
	}

	// --- the converter maps BOTH the scope and roles claims to authorities ---

	@Test
	void converterMapsScopeAndRolesClaims() {
		Jwt jwt = Jwt.withTokenValue("token")
				.header("alg", "none")
				.subject("bob")
				.claim("scope", "notes.read notes.write")
				.claim("roles", List.of("USER", "ADMIN"))
				.issuedAt(Instant.now())
				.expiresAt(Instant.now().plusSeconds(300))
				.build();

		JwtAuthenticationToken token =
				(JwtAuthenticationToken) this.jwtAuthenticationConverter.convert(jwt);

		assertThat(token.getAuthorities().stream().map(GrantedAuthority::getAuthority))
				.contains("SCOPE_notes.read", "SCOPE_notes.write", "ROLE_USER", "ROLE_ADMIN");
	}
}
