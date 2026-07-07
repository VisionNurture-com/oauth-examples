package com.example.memo.portal;

import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.core.user.OAuth2User;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;

/**
 * Shows who is signed in. By the time this handler runs, {@code oauth2Login()} has already
 * completed the flow and populated the principal, so the controller just reads the identity.
 *
 * <p>{@link OAuth2User#getName()} returns the {@code sub} claim from the authorization
 * server (for the Memo sample users, {@code alice} or {@code bob}).
 */
@Controller
public class HomeController {

	@GetMapping("/")
	public String home(@AuthenticationPrincipal OAuth2User principal, Model model) {
		model.addAttribute("username", principal.getName());
		return "home";
	}
}
