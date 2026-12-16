package com.secureauth;

import com.secureauth.credential.CredentialRepository;
import com.secureauth.user.*;
import jakarta.persistence.EntityManager;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.transaction.annotation.Transactional;

import static org.assertj.core.api.Assertions.*;

@SpringBootTest
@AutoConfigureMockMvc
@Transactional
class IdentityTest {
    @Autowired RegistrationService registration;
    @Autowired UserRepository users;
    @Autowired CredentialRepository credentials;
    @Autowired EntityManager entityManager;
    private final String name = "test-" + UUID.randomUUID();
    private final byte[] id = UUID.randomUUID().toString().getBytes(java.nio.charset.StandardCharsets.US_ASCII);
    private final byte[] key = {1, 2, 3};

    @Test
    void persistsOwnershipAndRevocation() {
        var owner = registration.registerNewUser(name.toUpperCase(), id, key, 9);
        var other = users.saveAndFlush(new User(name + "-other"));
        entityManager.clear();
        var loaded = users.findByUsername(name).orElseThrow();
        assertThat(loaded.getId()).isEqualTo(owner.getId());
        assertThat(loaded.getRole()).isEqualTo(User.Role.USER);
        assertThat(credentials.findActive(other.getId(), id)).isEmpty();
        var credential = credentials.findActive(owner.getId(), id).orElseThrow();
        assertThat(credential.getPublicKey()).isEqualTo(key);
        assertThat(credential.getSignatureCount()).isEqualTo(9);
        credential.revoke();
        assertThat(credentials.findActive(owner.getId(), id)).isEmpty();
    }

    @Test
    void disabledOwnersCannotUseCredentials() {
        var owner = registration.registerNewUser(name, id, key, 0);
        owner.disable();
        assertThat(credentials.findActive(owner.getId(), id)).isEmpty();
    }

    @Test
    void cannotAttachToExistingUsername() {
        registration.registerNewUser(name, id, key, 0);
        assertThatThrownBy(() -> registration.registerNewUser(name.toUpperCase(), key, key, 0))
                .isInstanceOf(DataIntegrityViolationException.class);
    }

    @Test
    void cannotReuseCredentialAcrossAccounts() {
        registration.registerNewUser(name, id, key, 0);
        assertThatThrownBy(() -> registration.registerNewUser(name + "-other", id, key, 0))
                .isInstanceOf(DataIntegrityViolationException.class);
    }
}
