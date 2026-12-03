package com.identity.sdk;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.source.JWKSourceBuilder;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.JWSVerificationKeySelector;
import com.nimbusds.jose.proc.SecurityContext;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.proc.ConfigurableJWTProcessor;
import com.nimbusds.jwt.proc.DefaultJWTClaimsVerifier;
import com.nimbusds.jwt.proc.DefaultJWTProcessor;

import java.net.URI;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Thread-safe RS256 JWT verifier backed by Nimbus JWKSource caching and kid-miss refresh.
 */
public class JwtVerifier {
    private final ConfigurableJWTProcessor<SecurityContext> jwtProcessor;

    public JwtVerifier(String jwksUrl, String expectedIssuer, String expectedAudience) throws Exception {
        JWKSource<SecurityContext> keySource = JWKSourceBuilder
                .create(URI.create(jwksUrl).toURL())
                .cache(true)
                .rateLimited(true)
                .build();

        ConfigurableJWTProcessor<SecurityContext> processor = new DefaultJWTProcessor<>();
        // Enforce RS256 allowlist
        processor.setJWSKeySelector(new JWSVerificationKeySelector<>(JWSAlgorithm.RS256, keySource));
        processor.setJWTClaimsSetVerifier(new DefaultJWTClaimsVerifier<>(
                expectedAudience,
                new JWTClaimsSet.Builder()
                        .issuer(expectedIssuer)
                        .claim("token_use", "access")
                        .build(),
                new HashSet<>(List.of("sub", "iss", "aud", "exp", "iat"))
        ));
        this.jwtProcessor = processor;
    }

    public JWTClaimsSet verify(String token) throws Exception {
        return jwtProcessor.process(token, null);
    }

    public static boolean hasScope(JWTClaimsSet claims, String requiredScope) throws Exception {
        String scope = claims.getStringClaim("scope");
        if (scope == null) return false;
        return Set.of(scope.split("\\s+")).contains(requiredScope);
    }

    public static boolean hasPermission(JWTClaimsSet claims, String requiredPermission) throws Exception {
        List<String> perms = claims.getStringListClaim("permissions");
        return perms != null && perms.contains(requiredPermission);
    }
}
