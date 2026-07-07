package com.example.memo.resourceserver;

import java.util.ArrayList;
import java.util.Collection;

import org.springframework.http.HttpStatus;
import org.springframework.security.access.prepost.PostAuthorize;
import org.springframework.security.access.prepost.PostFilter;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

/**
 * Memo notes API. Authorization is layered (article 017):
 *
 * <ol>
 * <li><b>Scope</b> — what the <i>client app</i> may do. URL rules in {@link SecurityConfig} require
 * {@code notes.read} for reads and {@code notes.write} for writes ({@code SCOPE_*} authorities).</li>
 * <li><b>Role</b> — what the <i>user</i> may do. The admin-only view uses {@code hasRole('ADMIN')}
 * ({@code ROLE_*} authorities carried in the token's {@code roles} claim, added by the
 * authorization server in article 017).</li>
 * <li><b>Ownership</b> — <i>whose</i> data it is. {@code @PostFilter} / {@code @PostAuthorize} keep a
 * regular user to their own notes ({@code owner == authentication.name}); an admin is exempt.</li>
 * </ol>
 *
 * <p>Scope and role are different axes: a client may hold {@code notes.read} yet the user still be
 * limited to their own notes, and only an admin user may list everyone's.
 */
@RestController
@RequestMapping("/api")
public class NotesController {

	private final NoteRepository repository;

	public NotesController(NoteRepository repository) {
		this.repository = repository;
	}

	/**
	 * Lists notes. Scope {@code notes.read} is required (URL rule). Ownership then filters the
	 * result: a regular user sees only their own notes, an admin sees everyone's.
	 * {@code @PostFilter} evaluates {@code filterObject} against each returned {@link Note} and
	 * drops the ones that fail.
	 */
	@GetMapping("/notes")
	@PostFilter("filterObject.owner == authentication.name or hasRole('ADMIN')")
	public Collection<Note> list() {
		// Copy: @PostFilter mutates the collection it filters, so never hand it the live
		// repository view (which would delete notes from the store).
		return new ArrayList<>(this.repository.findAll());
	}

	/**
	 * Returns a single note. Scope gates the read; {@code @PostAuthorize} then enforces ownership on
	 * the returned object — a user may fetch only their own note, an admin may fetch any.
	 */
	@GetMapping("/notes/{id}")
	@PostAuthorize("returnObject.owner == authentication.name or hasRole('ADMIN')")
	public Note get(@PathVariable long id) {
		Note note = this.repository.findById(id);
		if (note == null) {
			throw new ResponseStatusException(HttpStatus.NOT_FOUND);
		}
		return note;
	}

	/**
	 * Admin-only view of every note. This is the role (RBAC) gate: {@code hasRole('ADMIN')} requires
	 * the {@code ROLE_ADMIN} authority that came from the token's {@code roles} claim — independent
	 * of the {@code notes.read} scope the client must also hold (URL rule).
	 */
	@GetMapping("/admin/notes")
	@PreAuthorize("hasRole('ADMIN')")
	public Collection<Note> listAll() {
		return this.repository.findAll();
	}

	@PostMapping("/notes")
	@ResponseStatus(HttpStatus.CREATED)
	public Note create(@RequestBody NoteRequest request, @AuthenticationPrincipal Jwt jwt) {
		String owner = jwt != null ? jwt.getSubject() : "unknown";
		return this.repository.create(owner, request.title(), request.body());
	}

	/**
	 * Deletes a note. Method security enforces {@code notes.write} here — the URL rules
	 * in {@link SecurityConfig} only cover GET and POST, so this shows {@code @PreAuthorize}
	 * gating a handler the endpoint rules leave open (a read token is authenticated but
	 * still rejected).
	 */
	@DeleteMapping("/notes/{id}")
	@ResponseStatus(HttpStatus.NO_CONTENT)
	@PreAuthorize("hasAuthority('SCOPE_notes.write')")
	public void delete(@PathVariable long id) {
		this.repository.delete(id);
	}

	/** Request body for creating a note; the owner comes from the token subject. */
	public record NoteRequest(String title, String body) {
	}
}
