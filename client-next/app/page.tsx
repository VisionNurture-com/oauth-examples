import { cookies } from "next/headers";
import { cookieNames, oauthConfig } from "@/lib/oauth";

type Note = { id: number; owner: string; title: string; body: string };

async function fetchNotes(token: string): Promise<Note[] | null> {
  const res = await fetch(new URL("/api/notes", oauthConfig.resourceServer), {
    headers: { Authorization: `Bearer ${token}` },
    cache: "no-store",
  });
  if (!res.ok) {
    return null;
  }
  return (await res.json()) as Note[];
}

export default async function Home() {
  const cookieStore = await cookies();
  const token = cookieStore.get(cookieNames.accessToken)?.value;

  if (!token) {
    return (
      <main>
        <h1>Memo</h1>
        <p>Sign in to see your notes.</p>
        <a href="/login" data-testid="login-link">Sign in with OAuth</a>
      </main>
    );
  }

  const notes = await fetchNotes(token);

  return (
    <main>
      <h1>Memo</h1>
      <p data-testid="signed-in">You are signed in.</p>
      {notes === null ? (
        <p data-testid="notes-error">Could not load notes.</p>
      ) : (
        <ul data-testid="notes-list">
          {notes.map((note) => (
            <li key={note.id}>
              <strong>{note.title}</strong> — {note.body} <em>({note.owner})</em>
            </li>
          ))}
        </ul>
      )}
      <p><a href="/logout" data-testid="logout-link">Sign out</a></p>
    </main>
  );
}
