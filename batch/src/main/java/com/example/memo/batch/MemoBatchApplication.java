package com.example.memo.batch;

import java.util.Map;

import org.springframework.boot.CommandLineRunner;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Profile;

/**
 * memo-batch (article 015) — a background aggregation job that summarises Memo notes with
 * <b>no user present</b>. It authenticates as itself using the OAuth2 client-credentials grant
 * and reads the notes API with a {@code notes.read} token.
 *
 * <p>This is a plain background process, not a web app, so it runs headless
 * ({@code spring.main.web-application-type=none}) and does its work in a {@link CommandLineRunner}.
 * The {@code default} profile runs the job; tests use their own entry points and skip it.
 */
@SpringBootApplication
public class MemoBatchApplication {

	public static void main(String[] args) {
		SpringApplication.run(MemoBatchApplication.class, args);
	}

	/** Runs the nightly aggregation once at startup (skipped under the {@code test} profile). */
	@Bean
	@Profile("!test")
	CommandLineRunner runAggregation(MemoAggregator aggregator) {
		return args -> {
			Map<String, Long> byOwner = aggregator.notesPerOwner();
			System.out.println("Memo aggregation (client-credentials, no user):");
			byOwner.forEach((owner, count) -> System.out.println("  " + owner + ": " + count + " note(s)"));
		};
	}
}
