package com.secureauth.auth;

import com.secureauth.challenge.*;
import com.secureauth.audit.AuditLog;
import com.secureauth.risk.RiskService;
import com.secureauth.risk.RiskPolicy.Decision;
import com.secureauth.common.SecurityErrors.ChallengeFailure;
import java.time.Instant;
import com.secureauth.credential.CredentialRepository;
import com.secureauth.user.RegistrationService;
import com.secureauth.user.User;
import com.secureauth.user.UserRepository;
import com.yubico.webauthn.*;
import com.yubico.webauthn.data.*;
import com.yubico.webauthn.exception.AssertionFailedException;
import com.yubico.webauthn.exception.RegistrationFailedException;
import java.io.IOException;
import java.io.Serializable;
import java.util.UUID;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import static com.secureauth.challenge.ChallengeContext.Purpose.*;

@Service
public class PasskeyService {
    record Pending(UUID subject, UUID ceremony, UUID challengeId, String options, boolean registration, Instant expiresAt)
            implements Serializable {
        ChallengeContext context() {
            return new ChallengeContext(subject, ceremony, registration ? REGISTRATION : AUTHENTICATION, null, null);
        }
    }
    record Started(Pending pending, String browserJson) {}
    public record Identity(UUID userId, UUID credentialId, String username) implements Serializable {}

    record Login(Identity identity, Decision risk) {}
    private final RiskService risk;
    private final AuditLog audit;
    private final RelyingParty rp;
    private final ChallengeService challenges;
    private final RegistrationService registration;
    private final CredentialRepository credentials;
    private final UserRepository users;

    public PasskeyService(RelyingParty rp, ChallengeService challenges, RegistrationService registration,
                          CredentialRepository credentials, UserRepository users, AuditLog audit, RiskService risk) {
        this.audit = audit;
        this.risk = risk;
        this.rp = rp;
        this.challenges = challenges;
        this.registration = registration;
        this.credentials = credentials;
        this.users = users;
    }

    Started start(String username) throws IOException {
        boolean registering = username != null;
        UUID subject = UUID.randomUUID();
        UUID ceremony = UUID.randomUUID();
        String name = registering ? User.normalize(username) : null;
        if (registering && users.findByUsername(name).isPresent()) {
            throw new IllegalArgumentException();
        }
        var challenge = challenges.issue(new ChallengeContext(subject, ceremony,
                registering ? REGISTRATION : AUTHENTICATION, null, null));
        var nonce = new ByteArray(java.util.Base64.getUrlDecoder().decode(challenge.base64Url()));
        if (registering) {
            var user = UserIdentity.builder().name(name).displayName(name).id(PasskeyStore.handle(subject)).build();
            var selection = AuthenticatorSelectionCriteria.builder().residentKey(ResidentKeyRequirement.REQUIRED)
                    .userVerification(UserVerificationRequirement.REQUIRED).build();
            var options = rp.startRegistration(StartRegistrationOptions.builder().user(user)
                    .authenticatorSelection(selection).build()).toBuilder().challenge(nonce).build();
            return new Started(new Pending(subject, ceremony, challenge.id(), options.toJson(), true, challenge.expiresAt()),
                    options.toCredentialsCreateJson());
        }
        // Discoverable credentials identify the owner only after the browser chooses a passkey.
        var request = rp.startAssertion(StartAssertionOptions.builder()
                .userVerification(UserVerificationRequirement.REQUIRED).build());
        var options = request.getPublicKeyCredentialRequestOptions().toBuilder().challenge(nonce).build();
        request = request.toBuilder().publicKeyCredentialRequestOptions(options).build();
        return new Started(new Pending(subject, ceremony, challenge.id(), request.toJson(), false, challenge.expiresAt()),
                request.toCredentialsGetJson());
    }

    @Transactional
    public void register(Pending pending, String response) throws IOException, RegistrationFailedException {
        var options = PublicKeyCredentialCreationOptions.fromJson(pending.options());
        var result = rp.finishRegistration(FinishRegistrationOptions.builder().request(options)
                .response(PublicKeyCredential.parseRegistrationResponseJson(response)).build());
        consume(pending.challengeId(), pending.context(), options.getChallenge());
        User created = registration.registerNewUser(options.getUser().getName(), pending.subject(),
                result.getKeyId().getId().getBytes(), result.getPublicKeyCose().getBytes(), result.getSignatureCount());
        audit.append("USER_REGISTERED", created.getId(), "SUCCESS", "");
        audit.append("PASSKEY_REGISTERED", created.getId(), "SUCCESS", "");
    }

    @Transactional
    public Login authenticate(Pending pending, String response) throws IOException, AssertionFailedException {
        Identity identity = verify(pending.options(), response, pending.challengeId(), pending.context());
        Decision decision = risk.evaluate(identity.userId(), 0);
        audit.append("AUTHENTICATION_SUCCESS", identity.userId(), "SUCCESS", decision.summary());
        return new Login(identity, decision);
    }

    public AssertionRequest transactionRequest(String username, Challenge challenge) {
        var request = rp.startAssertion(StartAssertionOptions.builder().username(username)
                .userVerification(UserVerificationRequirement.REQUIRED).build());
        var nonce = new ByteArray(java.util.Base64.getUrlDecoder().decode(challenge.base64Url()));
        return request.toBuilder().publicKeyCredentialRequestOptions(request.getPublicKeyCredentialRequestOptions()
                .toBuilder().challenge(nonce).build()).build();
    }

    @Transactional
    public Identity verify(String options, String response, UUID challengeId, ChallengeContext context)
            throws IOException, AssertionFailedException {
        var request = AssertionRequest.fromJson(options);
        var result = rp.finishAssertion(FinishAssertionOptions.builder().request(request)
                .response(PublicKeyCredential.parseAssertionResponseJson(response)).build());
        if (!result.isSuccess()) {
            throw new IllegalArgumentException();
        }
        var user = users.findByUsername(result.getUsername()).orElseThrow(IllegalArgumentException::new);
        var credential = credentials.findActive(user.getId(), result.getCredential().getCredentialId().getBytes())
                .orElseThrow(IllegalArgumentException::new);
        if (!PasskeyStore.handle(user.getUserHandle()).equals(result.getCredential().getUserHandle())) {
            throw new IllegalArgumentException();
        }
        if (context.purpose() == TRANSACTION && !context.subject().equals(user.getId())) {
            throw new IllegalArgumentException();
        }
        consume(challengeId, context, request.getPublicKeyCredentialRequestOptions().getChallenge());
        credential.recordVerifiedUse(result.getSignatureCount());
        return new Identity(user.getId(), credential.getId(), user.getUsername());
    }

    private void consume(UUID id, ChallengeContext context, ByteArray expected) {
        challenges.consume(id, context)
                .filter(c -> c.base64Url().equals(expected.getBase64Url()))
                .orElseThrow(() -> new ChallengeFailure(false));
    }
}
