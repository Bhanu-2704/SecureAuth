package com.secureauth.user;

import jakarta.persistence.*;
import java.time.Instant;
import java.util.Locale;
import java.util.UUID;

@Entity
@Table(name = "users", schema = "secureauth")
public class User {
    public enum Role { USER, ADMIN }
    public enum Status { ACTIVE, DISABLED }

    @Id @GeneratedValue(strategy = GenerationType.UUID)
    private UUID id;
    @Column(updatable = false)
    private UUID userHandle;
    private String username;
    @Enumerated(EnumType.STRING)
    private Role role = Role.USER;
    @Enumerated(EnumType.STRING)
    private Status status = Status.ACTIVE;
    private Instant createdAt = Instant.now();

    protected User() {}

    public User(String username) {
        this(username, UUID.randomUUID());
    }

    public User(String username, UUID userHandle) {
        this.userHandle = userHandle;
        this.username = normalize(username);
    }

    public static String normalize(String username) {
        if (username == null || !username.strip().matches("[A-Za-z0-9_.-]{1,64}")) {
            throw new IllegalArgumentException("Invalid username");
        }
        return username.strip().toLowerCase(Locale.ROOT);
    }

    public void disable() { status = Status.DISABLED; }

    public UUID getUserHandle() { return userHandle; }
    public UUID getId() { return id; }
    public String getUsername() { return username; }
    public Role getRole() { return role; }
    public Status getStatus() { return status; }
    public Instant getCreatedAt() { return createdAt; }
}
