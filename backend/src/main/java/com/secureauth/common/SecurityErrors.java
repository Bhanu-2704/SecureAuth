package com.secureauth.common;

import com.secureauth.audit.AuditLog;
import com.secureauth.auth.PasskeyService.Identity;
import com.secureauth.risk.RiskService;
import com.yubico.webauthn.exception.AssertionFailedException;
import com.yubico.webauthn.exception.RegistrationFailedException;
import jakarta.servlet.http.HttpServletRequest;
import java.io.IOException;
import java.util.Map;
import java.util.UUID;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.dao.OptimisticLockingFailureException;
import org.springframework.http.*;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.web.servlet.HandlerMapping;

@RestControllerAdvice
public class SecurityErrors {
    public static class ChallengeFailure extends IllegalArgumentException {
        final String event;
        public ChallengeFailure(boolean expired) {
            event = expired ? "CHALLENGE_EXPIRED" : "REPLAY_ATTEMPT";
        }
    }

    private final AuditLog audit;
    private final RiskService risk;

    public SecurityErrors(AuditLog audit, RiskService risk) {
        this.audit = audit;
        this.risk = risk;
    }

    @ExceptionHandler(RiskService.Blocked.class)
    ResponseEntity<?> blocked(RiskService.Blocked ex) {
        audit.append("HIGH_RISK", ex.user, "BLOCKED", ex.decision.summary());
        return ResponseEntity.status(403).body(Map.of("error", "Temporarily blocked", "risk", ex.decision));
    }

    @ExceptionHandler({IOException.class, IllegalArgumentException.class, RegistrationFailedException.class,
            AssertionFailedException.class, DataIntegrityViolationException.class, OptimisticLockingFailureException.class,
            ResponseStatusException.class, HttpMessageNotReadableException.class})
    ResponseEntity<?> rejected(Exception ex, HttpServletRequest request, @AuthenticationPrincipal Identity identity) {
        String route = String.valueOf(request.getAttribute(HandlerMapping.BEST_MATCHING_PATTERN_ATTRIBUTE));
        UUID user = identity == null ? null : identity.userId();
        int code = ex instanceof ResponseStatusException status ? status.getStatusCode().value() : 400;
        if (ex instanceof ChallengeFailure failure) audit.append(failure.event, user, "DENIED", route);
        if (route.endsWith("/login/verify") || route.endsWith("/authorize")) {
            risk.failed(user);
        }
        if (route.contains("/login/")) {
            audit.append("AUTHENTICATION_FAILURE", null, "DENIED", route);
        } else if (route.contains("/register/")) {
            audit.append("REGISTRATION_FAILURE", null, "DENIED", route);
        } else if (route.contains("/transactions")) {
            String type = code == 409 && (route.endsWith("/consume") || route.endsWith("/authorize"))
                    ? "POSSIBLE_REPLAY" : "TRANSACTION_DENIED";
            audit.append(type, user, "DENIED", route);
        }
        return ResponseEntity.status(code).body(Map.of("error", "Request rejected. Start again."));
    }
}
