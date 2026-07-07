package com.example.memo.resourceserver;

import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.jwt.Jwt;

/**
 * RFC 8707 audience validation (article 018) — the check that turns this resource server into a
 * proper MCP server.
 *
 * <p>An access token's {@code aud} claim says which resource server it was minted for. This
 * validator rejects any token whose {@code aud} does not include <em>this</em> server's canonical
 * URI, so a token issued for another API cannot be replayed here. The authorization server writes
 * {@code aud} from the client's RFC 8707 {@code resource} parameter (see the Memo agent, article
 * 018).
 *
 * <p>It is added to the {@link org.springframework.security.oauth2.jwt.JwtDecoder} alongside the
 * default validators (signature is checked by the decoder; expiry by
 * {@code JwtValidators.createDefault()}), so a wrong-audience token fails validation and the
 * resource server answers {@code 401 invalid_token}.
 */
public final class AudienceValidator implements OAuth2TokenValidator<Jwt> {

	private final String audience;

	/** @param audience this resource server's canonical URI, e.g. {@code http://127.0.0.1:8080} */
	public AudienceValidator(String audience) {
		this.audience = audience;
	}

	@Override
	public OAuth2TokenValidatorResult validate(Jwt token) {
		if (token.getAudience() != null && token.getAudience().contains(this.audience)) {
			return OAuth2TokenValidatorResult.success();
		}
		OAuth2Error error = new OAuth2Error(
				OAuth2ErrorCodes.INVALID_TOKEN,
				"The token audience (aud) does not include this resource server: " + this.audience,
				"https://datatracker.ietf.org/doc/html/rfc8707");
		return OAuth2TokenValidatorResult.failure(error);
	}
}
