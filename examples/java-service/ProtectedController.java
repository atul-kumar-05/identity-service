package com.example.service;

import com.identity.sdk.JwtVerifier;
import com.nimbusds.jwt.JWTClaimsSet;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

@RestController
public class ProtectedController {
    private final JwtVerifier verifier;

    public ProtectedController() throws Exception {
        this.verifier = new JwtVerifier(
                "http://localhost:8080/.well-known/jwks.json",
                "http://localhost:8080",
                "orders-api"
        );
    }

    @GetMapping("/api/orders")
    public ResponseEntity<?> getOrders(@RequestHeader(value = "Authorization", required = false) String auth) {
        if (auth == null || !auth.startsWith("Bearer ")) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(Map.of("error", "missing_token"));
        }
        try {
            JWTClaimsSet claims = verifier.verify(auth.substring("Bearer ".length()));
            if (!JwtVerifier.hasScope(claims, "orders:read")) {
                return ResponseEntity.status(HttpStatus.FORBIDDEN).body(Map.of("error", "insufficient_scope"));
            }
            return ResponseEntity.ok(Map.of("sub", claims.getSubject(), "orders", new String[]{"ord-101"}));
        } catch (Exception e) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(Map.of("error", "invalid_token"));
        }
    }
}
