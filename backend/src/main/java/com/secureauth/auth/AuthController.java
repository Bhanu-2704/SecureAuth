package com.secureauth.auth;

import com.fasterxml.jackson.databind.JsonNode;
import com.secureauth.auth.PasskeyService.*;
import com.secureauth.audit.AuditLog;
import com.secureauth.risk.RiskService;
import com.secureauth.common.SecurityErrors.ChallengeFailure;
import com.secureauth.credential.Credential;
import com.secureauth.credential.CredentialRepository;
import com.secureauth.user.User;
import com.secureauth.user.UserRepository;
import com.yubico.webauthn.exception.AssertionFailedException;
import com.yubico.webauthn.exception.RegistrationFailedException;
import jakarta.servlet.http.*;
import java.io.IOException;
import java.time.Instant;
import java.util.*;
import org.springframework.http.*;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;

@RestController
@RequestMapping("/api/v1")
public class AuthController {
    private final UserRepository users;
    private final RiskService risk;
    private final AuditLog audit;
    private final PasskeyService passkeys;
    private final CredentialRepository credentials;
    private final HttpSessionSecurityContextRepository contexts;

    public AuthController(PasskeyService passkeys, CredentialRepository credentials,
                          HttpSessionSecurityContextRepository contexts, RiskService risk, AuditLog audit, UserRepository users) {
        this.users = users;
        this.risk = risk;
        this.audit = audit;
        this.passkeys = passkeys;
        this.credentials = credentials;
        this.contexts = contexts;
    }

    @GetMapping("/auth/csrf")
    Map<String, String> csrf(CsrfToken token) {
        return Map.of("token", token.getToken());
    }

    record Registration(String username) {}

    @PostMapping(value = "/auth/register/options", produces = MediaType.APPLICATION_JSON_VALUE)
    String registerOptions(@RequestBody Registration body, HttpSession session) throws IOException {
        return begin(passkeys.start(User.normalize(body.username())), session);
    }

    @PostMapping(value = "/auth/login/options", produces = MediaType.APPLICATION_JSON_VALUE)
    String loginOptions(HttpSession session) throws IOException {
        return begin(passkeys.start(null), session);
    }

    private String begin(Started started, HttpSession session) {
        session.setAttribute("pending", started.pending());
        return started.browserJson();
    }

    private Pending take(HttpSession session, boolean registering) {
        if (!(session.getAttribute("pending") instanceof Pending pending) || pending.registration() != registering) {
            throw new ChallengeFailure(false);
        }
        session.removeAttribute("pending");
        if (pending.expiresAt() == null || !Instant.now().isBefore(pending.expiresAt())) {
            throw new ChallengeFailure(true);
        }
        return pending;
    }

    @PostMapping("/auth/register/verify")
    @ResponseStatus(HttpStatus.CREATED)
    void register(@RequestBody JsonNode response, HttpSession session) throws IOException, RegistrationFailedException {
        passkeys.register(take(session, true), response.toString());
    }

    @PostMapping("/auth/login/verify")
    void login(@RequestBody JsonNode response, HttpServletRequest request, HttpServletResponse reply)
            throws IOException, AssertionFailedException {
        var login = passkeys.authenticate(take(request.getSession(), false), response.toString());
        request.getSession().invalidate();
        request.getSession(true);
        var identity = login.identity();
        risk.remember(identity.userId(), login.risk());
        var context = SecurityContextHolder.createEmptyContext();
        context.setAuthentication(UsernamePasswordAuthenticationToken.authenticated(identity, null, List.of()));
        SecurityContextHolder.setContext(context);
        contexts.saveContext(context, request, reply);
    }

    @GetMapping("/auth/me")
    Map<String, Object> me(@AuthenticationPrincipal Identity identity, HttpSession session) {
        requireActive(identity, session);
        Map<String, Object> result = new HashMap<>();
        result.put("username", identity.username());
        result.put("userId", identity.userId());
        result.put("role", users.findById(identity.userId()).orElseThrow().getRole());
        result.put("risk", session.getAttribute("loginRisk"));
        return result;
    }

    @PostMapping("/auth/session-check")
    Map<String, Object> check(@AuthenticationPrincipal Identity identity, HttpSession session) {
        return me(identity, session);
    }

    record Summary(UUID id, Instant createdAt, Instant lastUsedAt, Credential.Status status) {}

    @GetMapping("/credentials")
    List<Summary> list(@AuthenticationPrincipal Identity identity, HttpSession session) {
        requireActive(identity, session);
        return credentials.findByUserId(identity.userId()).stream()
                .map(c -> new Summary(c.getId(), c.getCreatedAt(), c.getLastUsedAt(), c.getStatus())).toList();
    }

    @DeleteMapping("/credentials/{id}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    @Transactional
    public void revoke(@PathVariable UUID id, @AuthenticationPrincipal Identity identity, HttpSession session) {
        requireActive(identity, session);
        var credential = credentials.findByUserId(identity.userId()).stream().filter(c -> c.getId().equals(id))
                .findFirst().orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND));
        credential.revoke();
        audit.append("CREDENTIAL_REVOKED", identity.userId(), "SUCCESS", id.toString());
        if (id.equals(identity.credentialId())) {
            session.invalidate();
            SecurityContextHolder.clearContext();
        }
    }

    private void requireActive(Identity identity, HttpSession session) {
        if (!credentials.existsByIdAndUserIdAndStatusAndUserStatus(identity.credentialId(), identity.userId(),
                Credential.Status.ACTIVE, User.Status.ACTIVE)) {
            session.invalidate();
            SecurityContextHolder.clearContext();
            throw new ResponseStatusException(HttpStatus.FORBIDDEN);
        }
    }

}
