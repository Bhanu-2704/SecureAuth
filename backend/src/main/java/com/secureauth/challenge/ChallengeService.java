package com.secureauth.challenge;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Service;

@Service
public class ChallengeService {
    private final SecureRandom random = new SecureRandom();
    private final StringRedisTemplate redis;
    private final Duration ttl;

    public ChallengeService(StringRedisTemplate redis, @Value("${secureauth.challenge-ttl}") Duration ttl) {
        if (ttl.toMillis() < 1) {
            throw new IllegalArgumentException("Challenge TTL must be at least one millisecond");
        }
        this.redis = redis;
        this.ttl = ttl;
    }

    public Challenge issue(ChallengeContext context) {
        byte[] bytes = new byte[32];
        random.nextBytes(bytes);
        String encoded = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
        UUID id = UUID.randomUUID();
        Instant now = Instant.ofEpochMilli(System.currentTimeMillis());
        Challenge challenge = new Challenge(id, encoded, now, now.plus(ttl));
        String value = encoded + ":" + now.toEpochMilli() + ":" + challenge.expiresAt().toEpochMilli();
        if (!Boolean.TRUE.equals(redis.opsForValue().setIfAbsent(key(id, context), value, ttl))) {
            throw new IllegalStateException("Could not reserve challenge");
        }
        return challenge;
    }

    public Optional<Challenge> consume(UUID id, ChallengeContext expected) {
        // GETDEL is atomic. A different binding addresses a different key.
        String value = redis.opsForValue().getAndDelete(key(id, expected));
        if (value == null) {
            return Optional.empty();
        }
        String[] fields = value.split(":");
        Instant expires = Instant.ofEpochMilli(Long.parseLong(fields[2]));
        if (!Instant.now().isBefore(expires)) {
            return Optional.empty();
        }
        return Optional.of(new Challenge(id, fields[0], Instant.ofEpochMilli(Long.parseLong(fields[1])), expires));
    }

    static String key(UUID id, ChallengeContext context) {
        Objects.requireNonNull(id);
        String binding = context.subject() + ":" + context.ceremony() + ":" + context.purpose()
                + ":" + context.transactionId() + ":" + context.transactionHash();
        try {
            byte[] hash = MessageDigest.getInstance("SHA-256").digest(binding.getBytes(StandardCharsets.UTF_8));
            return "secureauth:challenge:v1:" + id + ":" + HexFormat.of().formatHex(hash);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }
}
