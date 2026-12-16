package com.secureauth.transaction;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.Currency;
import java.util.HexFormat;
import java.util.UUID;

public record Payment(UUID id, String clientId, UUID userId, String recipient, long amountMinor,
                      String currency, Instant createdAt, Instant expiresAt) {
    public Payment {
        // Restrict identifiers to unambiguous ASCII. The separator cannot occur in a field.
        if (!"abc-bank".equals(clientId) || userId == null || id == null || recipient == null
                || !recipient.matches("[A-Za-z0-9_.@-]{1,100}") || amountMinor <= 0
                || amountMinor > 9_007_199_254_740_991L || currency == null
                || !currency.matches("[A-Z]{3}") || Currency.getInstance(currency).getDefaultFractionDigits() < 0
                || createdAt == null || expiresAt == null || !createdAt.isBefore(expiresAt)) {
            throw new IllegalArgumentException();
        }
    }

    public String hash() {
        String canonical = String.join("|", "secureauth-v1", id.toString(), clientId, userId.toString(),
                recipient, Long.toString(amountMinor), currency, createdAt.toString(), expiresAt.toString());
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
                    .digest(canonical.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
