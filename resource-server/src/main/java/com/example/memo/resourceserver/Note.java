package com.example.memo.resourceserver;

/**
 * A note in the Memo world. {@code owner} is the username of the resource owner
 * (SG-20: fictional sample identities only, e.g. alice / bob).
 */
public record Note(long id, String owner, String title, String body) {
}
