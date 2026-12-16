package com.secureauth.transaction;

import com.fasterxml.jackson.databind.*;
import com.fasterxml.jackson.databind.cfg.CoercionAction;
import com.fasterxml.jackson.databind.cfg.CoercionInputShape;
import com.fasterxml.jackson.databind.type.LogicalType;
import com.secureauth.auth.PasskeyService.Identity;
import com.secureauth.credential.Credential;
import com.secureauth.credential.CredentialRepository;
import com.secureauth.transaction.TransactionService.*;
import com.secureauth.user.User;
import com.yubico.webauthn.exception.AssertionFailedException;
import jakarta.servlet.http.HttpSession;
import java.io.IOException;
import com.secureauth.common.SecurityErrors.ChallengeFailure;
import java.util.UUID;
import org.springframework.http.*;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;

@RestController
@RequestMapping("/api/v1/transactions")
public class TransactionController {
    private final TransactionService service;
    private final CredentialRepository credentials;
    private final ObjectMapper strict;

    public TransactionController(TransactionService service, CredentialRepository credentials, ObjectMapper mapper) {
        this.service = service;
        this.credentials = credentials;
        this.strict = mapper.copy().enable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES)
                .disable(DeserializationFeature.ACCEPT_FLOAT_AS_INT);
        strict.coercionConfigFor(LogicalType.Integer).setCoercion(CoercionInputShape.String, CoercionAction.Fail);
        strict.coercionConfigFor(LogicalType.Textual).setCoercion(CoercionInputShape.Integer, CoercionAction.Fail)
                .setCoercion(CoercionInputShape.Float, CoercionAction.Fail)
                .setCoercion(CoercionInputShape.Boolean, CoercionAction.Fail);
    }

    private <T> T parse(JsonNode body, Class<T> type) throws IOException {
        if (!body.isObject()) {
            throw new IllegalArgumentException();
        }
        return strict.treeToValue(body, type);
    }

    private UUID owner(Identity identity) {
        if (!credentials.existsByIdAndUserIdAndStatusAndUserStatus(identity.credentialId(), identity.userId(),
                Credential.Status.ACTIVE, User.Status.ACTIVE)) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN);
        }
        return identity.userId();
    }

    record Draft(String recipient, long amountMinor, String currency) {}
    record Approval(Payment payment, JsonNode assertion) {}

    @PostMapping
    @ResponseStatus(HttpStatus.CREATED)
    View create(@AuthenticationPrincipal Identity identity, @RequestBody JsonNode body) throws IOException {
        var draft = parse(body, Draft.class);
        return service.create(owner(identity), draft.recipient(), draft.amountMinor(), draft.currency());
    }

    @GetMapping("/{id}")
    View get(@PathVariable UUID id, @AuthenticationPrincipal Identity identity) {
        return service.get(id, owner(identity));
    }

    @PostMapping(value = "/{id}/challenge", produces = MediaType.APPLICATION_JSON_VALUE)
    String challenge(@PathVariable UUID id, @AuthenticationPrincipal Identity identity,
                     @RequestBody JsonNode body, HttpSession session) throws IOException {
        owner(identity);
        var start = service.start(id, identity, parse(body, Payment.class));
        session.setAttribute("approval", start.ceremony());
        return start.browserJson();
    }

    @PostMapping("/{id}/authorize")
    View authorize(@PathVariable UUID id, @AuthenticationPrincipal Identity identity,
                   @RequestBody JsonNode body, HttpSession session) throws IOException, AssertionFailedException {
        var approval = parse(body, Approval.class);
        if (approval.assertion() == null || !approval.assertion().isObject()) {
            throw new IllegalArgumentException();
        }
        var ceremony = (Ceremony) session.getAttribute("approval");
        session.removeAttribute("approval");
        if (ceremony == null) throw new ChallengeFailure(false);
        if (ceremony.expiresAt() == null || !java.time.Instant.now().isBefore(ceremony.expiresAt())) {
            throw new ChallengeFailure(true);
        }
        return service.authorize(id, owner(identity), approval.payment(), ceremony, approval.assertion().toString());
    }

    @PostMapping("/{id}/reject")
    View reject(@PathVariable UUID id, @AuthenticationPrincipal Identity identity,
                @RequestBody JsonNode body) throws IOException {
        return service.reject(id, owner(identity), parse(body, Payment.class));
    }

    @PostMapping("/{id}/consume")
    View consume(@PathVariable UUID id, @RequestBody JsonNode body) throws IOException {
        return service.consume(id, parse(body, Payment.class));
    }

}
