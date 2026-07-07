package com.example.memo.resourceserver;

import java.util.Collection;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;

import org.springframework.stereotype.Repository;

/**
 * In-memory store of Memo notes, seeded with fictional sample data (SG-20).
 * Sufficient for the companion examples — no database in the minimal base.
 */
@Repository
public class NoteRepository {

	private final ConcurrentHashMap<Long, Note> notes = new ConcurrentHashMap<>();
	private final AtomicLong sequence = new AtomicLong();

	public NoteRepository() {
		seed("alice", "Shopping", "milk, eggs, coffee");
		seed("alice", "Ideas", "write the OAuth series");
		seed("bob", "Standup", "finish the resource-server");
	}

	private void seed(String owner, String title, String body) {
		long id = this.sequence.incrementAndGet();
		this.notes.put(id, new Note(id, owner, title, body));
	}

	public Collection<Note> findAll() {
		return this.notes.values();
	}

	/** Returns the note with the given id, or {@code null} if none exists. */
	public Note findById(long id) {
		return this.notes.get(id);
	}

	public Note create(String owner, String title, String body) {
		long id = this.sequence.incrementAndGet();
		Note note = new Note(id, owner, title, body);
		this.notes.put(id, note);
		return note;
	}

	/** Removes a note; returns {@code true} if one existed for the given id. */
	public boolean delete(long id) {
		return this.notes.remove(id) != null;
	}
}
