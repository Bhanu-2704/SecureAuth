package com.secureauth.credential;

import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;

public interface CredentialRepository extends JpaRepository<Credential, UUID> {
    @org.springframework.data.jpa.repository.EntityGraph(attributePaths = "user")
    Optional<Credential> findByCredentialId(byte[] credentialId);
    java.util.List<Credential> findByUserId(UUID userId);
    boolean existsByIdAndUserIdAndStatusAndUserStatus(UUID id, UUID owner, Credential.Status status,
            com.secureauth.user.User.Status userStatus);

    @Query("""
        select c from Credential c join fetch c.user u
        where u.id = :owner and c.credentialId = :credentialId
          and c.status = 'ACTIVE' and u.status = 'ACTIVE'
        """)
    Optional<Credential> findActive(UUID owner, byte[] credentialId);
}
