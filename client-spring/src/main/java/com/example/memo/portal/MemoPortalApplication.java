package com.example.memo.portal;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

/**
 * memo-portal: a server-rendered Memo client (Spring MVC) for article 010.
 *
 * <p>It logs users in with Spring Security's {@code oauth2Login()} against the shared
 * Spring Authorization Server. Because it delegates authentication to the same AS as the
 * Next.js {@code memo-web} client, signing in once at the AS gives single sign-on (SSO)
 * across both apps.
 */
@SpringBootApplication
public class MemoPortalApplication {

	public static void main(String[] args) {
		SpringApplication.run(MemoPortalApplication.class, args);
	}
}
