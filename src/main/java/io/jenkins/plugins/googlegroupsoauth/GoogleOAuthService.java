package io.jenkins.plugins.googlegroupsoauth;

import com.google.api.client.googleapis.auth.oauth2.GoogleAuthorizationCodeRequestUrl;
import com.google.api.client.googleapis.auth.oauth2.GoogleAuthorizationCodeTokenRequest;
import com.google.api.client.googleapis.auth.oauth2.GoogleIdToken;
import com.google.api.client.googleapis.auth.oauth2.GoogleIdTokenVerifier;
import com.google.api.client.googleapis.auth.oauth2.GoogleTokenResponse;
import com.google.api.client.http.HttpTransport;
import com.google.api.client.json.JsonFactory;
import com.google.api.client.json.gson.GsonFactory;
import edu.umd.cs.findbugs.annotations.CheckForNull;
import edu.umd.cs.findbugs.annotations.NonNull;
import hudson.util.Secret;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Google OAuth 2.0 code flow: authorization URL construction, code exchange, and ID token
 * verification including the {@code hd} (hosted domain) claim check.
 */
class GoogleOAuthService {

    static final List<String> SCOPES = List.of(
            "openid",
            "email",
            "profile",
            "https://www.googleapis.com/auth/cloud-identity.groups.readonly");

    private final String clientId;
    private final Secret clientSecret;
    private final Set<String> allowedDomains;
    private final HttpTransport transport;
    private final JsonFactory jsonFactory = GsonFactory.getDefaultInstance();
    private final GoogleIdTokenVerifier verifier;

    GoogleOAuthService(
            @NonNull String clientId,
            @CheckForNull Secret clientSecret,
            @CheckForNull String hostedDomain,
            @NonNull HttpTransport transport) {
        this(clientId, clientSecret, hostedDomain, transport,
                new GoogleIdTokenVerifier.Builder(transport, GsonFactory.getDefaultInstance())
                        .setAudience(Collections.singleton(clientId))
                        .build());
    }

    /** Test constructor allowing the signature/issuer/audience verifier to be stubbed. */
    GoogleOAuthService(
            @NonNull String clientId,
            @CheckForNull Secret clientSecret,
            @CheckForNull String hostedDomain,
            @NonNull HttpTransport transport,
            @NonNull GoogleIdTokenVerifier verifier) {
        this.clientId = clientId;
        this.clientSecret = clientSecret;
        this.allowedDomains = parseHostedDomains(hostedDomain);
        this.transport = transport;
        this.verifier = verifier;
    }

    /**
     * Parses a comma-separated {@code hostedDomain} setting into an ordered, deduplicated set
     * of lowercase domain names. Blank segments are ignored.
     */
    @NonNull
    static Set<String> parseHostedDomains(@CheckForNull String hostedDomain) {
        if (hostedDomain == null) {
            return Set.of();
        }
        Set<String> domains = new LinkedHashSet<>();
        for (String part : hostedDomain.split(",", -1)) {
            String trimmed = part.trim().toLowerCase(Locale.ROOT);
            if (!trimmed.isEmpty()) {
                domains.add(trimmed);
            }
        }
        return Collections.unmodifiableSet(domains);
    }

    /**
     * Builds the Google authorization endpoint URL with PKCE (S256) and the {@code hd} hint.
     * Sends the single domain when one is configured, or {@code hd=*} when multiple domains
     * are allowed so Google's account chooser accepts any organization domain. The {@code hd}
     * parameter is only a UI hint; the authoritative check is {@link #verifyAndGetPayload} on
     * the returned ID token.
     */
    @NonNull
    String buildAuthorizationUrl(@NonNull String redirectUri, @NonNull String state, @NonNull String codeChallenge) {
        GoogleAuthorizationCodeRequestUrl url = new GoogleAuthorizationCodeRequestUrl(clientId, redirectUri, SCOPES);
        url.setState(state);
        url.set("code_challenge", codeChallenge);
        url.set("code_challenge_method", "S256");
        if (allowedDomains.size() == 1) {
            url.set("hd", allowedDomains.iterator().next());
        } else if (!allowedDomains.isEmpty()) {
            url.set("hd", "*");
        }
        return url.build();
    }

    @NonNull
    GoogleTokenResponse exchangeCode(@NonNull String code, @NonNull String redirectUri, @NonNull String codeVerifier)
            throws IOException {
        GoogleAuthorizationCodeTokenRequest request = new GoogleAuthorizationCodeTokenRequest(
                transport, jsonFactory, clientId,
                clientSecret != null ? clientSecret.getPlainText() : "",
                code, redirectUri);
        request.set("code_verifier", codeVerifier);
        return request.execute();
    }

    @NonNull
    GoogleIdToken.Payload verifyAndGetPayload(@NonNull GoogleTokenResponse tokenResponse)
            throws IOException, GeneralSecurityException {
        String idTokenString = tokenResponse.getIdToken();
        if (idTokenString == null) {
            throw new GeneralSecurityException("Token response contained no ID token");
        }
        return verifyAndGetPayload(GoogleIdToken.parse(jsonFactory, idTokenString));
    }

    /**
     * Verifies signature, issuer, audience and expiry via {@link GoogleIdTokenVerifier}, then
     * enforces {@code email_verified} and that the {@code hd} claim matches one of the
     * configured hosted domains (defense in depth on top of the Internal consent screen).
     */
    @NonNull
    GoogleIdToken.Payload verifyAndGetPayload(@NonNull GoogleIdToken idToken)
            throws IOException, GeneralSecurityException {
        if (!verifier.verify(idToken)) {
            throw new GeneralSecurityException(
                    "ID token failed verification (signature/issuer/audience/expiry)");
        }
        GoogleIdToken.Payload payload = idToken.getPayload();
        if (payload.getSubject() == null || payload.getSubject().isEmpty()) {
            throw new GeneralSecurityException("ID token contains no sub claim");
        }
        if (payload.getEmail() == null) {
            throw new GeneralSecurityException("ID token contains no email claim");
        }
        if (!Boolean.TRUE.equals(payload.getEmailVerified())) {
            throw new GeneralSecurityException("Email " + payload.getEmail() + " is not verified by Google");
        }
        String hd = payload.getHostedDomain();
        if (hd == null || !allowedDomains.contains(hd.toLowerCase(Locale.ROOT))) {
            throw new GeneralSecurityException(
                    "ID token hd claim '" + hd + "' does not match allowed hosted domain(s) '"
                            + String.join(", ", allowedDomains) + "'");
        }
        return payload;
    }
}
