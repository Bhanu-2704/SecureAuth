package com.secureauth.auth;

import com.secureauth.credential.Credential;
import com.secureauth.credential.CredentialRepository;
import com.secureauth.user.User;
import com.secureauth.user.UserRepository;
import com.yubico.webauthn.RegisteredCredential;
import com.yubico.webauthn.data.ByteArray;
import com.yubico.webauthn.data.PublicKeyCredentialDescriptor;
import java.nio.ByteBuffer;
import java.util.*;
import java.util.stream.Collectors;
import org.springframework.stereotype.Component;

@Component
public class PasskeyStore implements com.yubico.webauthn.CredentialRepository {
    private final UserRepository users;
    private final CredentialRepository credentials;

    public PasskeyStore(UserRepository users, CredentialRepository credentials) {
        this.users = users;
        this.credentials = credentials;
    }

    static ByteArray handle(UUID id) {
        return new ByteArray(ByteBuffer.allocate(16).putLong(id.getMostSignificantBits())
                .putLong(id.getLeastSignificantBits()).array());
    }

    @Override
    public Set<PublicKeyCredentialDescriptor> getCredentialIdsForUsername(String username) {
        return users.findByUsername(username).stream().flatMap(u -> credentials.findByUserId(u.getId()).stream())
                .map(c -> PublicKeyCredentialDescriptor.builder().id(new ByteArray(c.getCredentialId())).build())
                .collect(Collectors.toSet());
    }

    @Override
    public Optional<ByteArray> getUserHandleForUsername(String username) {
        return users.findByUsername(username).filter(u -> u.getStatus() == User.Status.ACTIVE)
                .map(u -> handle(u.getUserHandle()));
    }

    @Override
    public Optional<String> getUsernameForUserHandle(ByteArray userHandle) {
        if (userHandle.size() != 16) {
            return Optional.empty();
        }
        ByteBuffer bytes = ByteBuffer.wrap(userHandle.getBytes());
        return users.findByUserHandle(new UUID(bytes.getLong(), bytes.getLong()))
                .filter(u -> u.getStatus() == User.Status.ACTIVE).map(User::getUsername);
    }

    @Override
    public Optional<RegisteredCredential> lookup(ByteArray id, ByteArray userHandle) {
        return lookupAll(id).stream().filter(c -> c.getUserHandle().equals(userHandle)).findFirst();
    }

    @Override
    public Set<RegisteredCredential> lookupAll(ByteArray id) {
        return credentials.findByCredentialId(id.getBytes()).stream()
                .filter(c -> c.getStatus() == Credential.Status.ACTIVE && c.getUser().getStatus() == User.Status.ACTIVE)
                .map(c -> RegisteredCredential.builder().credentialId(id).userHandle(handle(c.getUser().getUserHandle()))
                        .publicKeyCose(new ByteArray(c.getPublicKey())).signatureCount(c.getSignatureCount()).build())
                .collect(Collectors.toSet());
    }
}
