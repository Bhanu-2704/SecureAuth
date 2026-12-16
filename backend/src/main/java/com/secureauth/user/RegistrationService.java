package com.secureauth.user;

import java.util.UUID;
import com.secureauth.credential.Credential;
import com.secureauth.credential.CredentialRepository;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class RegistrationService {
    private final UserRepository users;
    private final CredentialRepository credentials;

    public RegistrationService(UserRepository users, CredentialRepository credentials) {
        this.users = users;
        this.credentials = credentials;
    }

    // Only called after WebAuthn verification. Never reuse an account by username.
    @Transactional
    public User registerNewUser(String username, byte[] credentialId, byte[] publicKey, long counter) {
        return registerNewUser(username, UUID.randomUUID(), credentialId, publicKey, counter);
    }

    @Transactional
    public User registerNewUser(String username, UUID handle, byte[] credentialId, byte[] publicKey, long counter) {
        User user = users.saveAndFlush(new User(username, handle));
        credentials.saveAndFlush(new Credential(user, credentialId, publicKey, counter));
        return user;
    }
}
