package com.secureauth.challenge;

import java.time.Instant;
import java.util.UUID;

public record Challenge(UUID id, String base64Url, Instant createdAt, Instant expiresAt) {}
