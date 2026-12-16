package com.secureauth.credential;

import com.secureauth.user.User;
import jakarta.persistence.*;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "credentials", schema = "secureauth")
public class Credential {
    public enum Status { ACTIVE, REVOKED }

    @Id @GeneratedValue(strategy = GenerationType.UUID)
    private UUID id;
    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "user_id", updatable = false)
    private User user;
    private byte[] credentialId;
    private byte[] publicKey;
    @Version
    private long version;
    private long signatureCount;
    @Enumerated(EnumType.STRING)
    private Status status = Status.ACTIVE;
    private Instant createdAt = Instant.now();
    private Instant lastUsedAt;

    protected Credential() {}

    public Credential(User owner, byte[] credentialId, byte[] publicKey, long signatureCount) {
        if (owner.getStatus() != User.Status.ACTIVE || credentialId.length == 0
                || credentialId.length > 1023 || publicKey.length == 0
                || signatureCount < 0 || signatureCount > 0xffff_ffffL) {
            throw new IllegalArgumentException("Invalid credential or inactive owner");
        }
        this.user = owner;
        this.credentialId = credentialId.clone();
        this.publicKey = publicKey.clone();
        this.signatureCount = signatureCount;
    }

    public void recordVerifiedUse(long count) {
        signatureCount = count;
        lastUsedAt = Instant.now();
    }

    public void revoke() { status = Status.REVOKED; }

    public UUID getId() { return id; }
    public User getUser() { return user; }
    public byte[] getCredentialId() { return credentialId.clone(); }
    public byte[] getPublicKey() { return publicKey.clone(); }
    public long getSignatureCount() { return signatureCount; }
    public Status getStatus() { return status; }
    public Instant getCreatedAt() { return createdAt; }
    public Instant getLastUsedAt() { return lastUsedAt; }
}
