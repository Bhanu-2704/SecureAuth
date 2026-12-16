package com.secureauth.challenge;

import java.util.Objects;
import java.util.UUID;

public record ChallengeContext(UUID subject, UUID ceremony, Purpose purpose,
                               UUID transactionId, String transactionHash) {
    public enum Purpose { REGISTRATION, AUTHENTICATION, TRANSACTION }

    public ChallengeContext {
        Objects.requireNonNull(subject);
        Objects.requireNonNull(ceremony);
        Objects.requireNonNull(purpose);
        if (purpose == Purpose.TRANSACTION) {
            if (transactionId == null || transactionHash == null || !transactionHash.matches("[a-f0-9]{64}")) {
                throw new IllegalArgumentException("Transaction ID and SHA-256 digest required");
            }
        } else if (transactionId != null || transactionHash != null) {
            throw new IllegalArgumentException("Unexpected transaction binding");
        }
    }
}
