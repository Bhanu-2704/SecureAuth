package com.secureauth.transaction;

import com.secureauth.auth.PasskeyService;
import com.secureauth.risk.RiskService;
import com.secureauth.risk.RiskPolicy.Decision;
import com.secureauth.audit.AuditLog;
import com.secureauth.auth.PasskeyService.Identity;
import com.secureauth.challenge.ChallengeContext;
import com.secureauth.challenge.ChallengeService;
import com.yubico.webauthn.exception.AssertionFailedException;
import java.io.IOException;
import java.io.Serializable;
import java.sql.Timestamp;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.UUID;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

import static org.springframework.http.HttpStatus.*;

@Service
public class TransactionService {
    public record View(Payment payment, String transactionHash, String status, Decision risk, Instant validUntil) {
        View(Payment payment, String hash, String status) {
            this(payment, hash, status, null, payment.expiresAt());
        }
    }
    record Ceremony(UUID id, UUID nonce, UUID challengeId, String options, Instant expiresAt) implements Serializable {}
    record Start(Ceremony ceremony, String browserJson) {}

    private final RiskService risk;
    private final AuditLog audit;
    private final JdbcTemplate db;
    private final ChallengeService challenges;
    private final PasskeyService passkeys;

    public TransactionService(JdbcTemplate db, ChallengeService challenges, PasskeyService passkeys,
                              RiskService risk, AuditLog audit) {
        this.audit = audit;
        this.risk = risk;
        this.db = db;
        this.challenges = challenges;
        this.passkeys = passkeys;
    }

    @Transactional
    public View create(UUID owner, String recipient, long amountMinor, String currency) {
        Decision decision = risk.evaluate(owner, amountMinor);
        Instant now = Instant.now().truncatedTo(ChronoUnit.MILLIS);
        var p = new Payment(UUID.randomUUID(), "abc-bank", owner, recipient, amountMinor, currency,
                now, now.plusSeconds(risk.lifetime(decision)));
        db.update("""
                INSERT INTO secureauth.transactions
                (id,client_id,user_id,recipient,amount_minor,currency,transaction_hash,created_at,expires_at)
                VALUES (?,?,?,?,?,?,?,?,?)
                """, p.id(), p.clientId(), owner, recipient, amountMinor, currency, p.hash(),
                Timestamp.from(now), Timestamp.from(p.expiresAt()));
        audit.append("TRANSACTION_CREATED", owner, "SUCCESS", p.id() + " " + decision.summary());
        return new View(p, p.hash(), "PENDING", decision, p.expiresAt());
    }

    @Transactional
    public View get(UUID id, UUID owner) {
        db.update("""
                UPDATE secureauth.transactions SET status='EXPIRED'
                WHERE id=? AND user_id=? AND status IN ('PENDING','AUTHORIZED') AND
                (expires_at<=clock_timestamp() OR EXISTS (
                    SELECT 1 FROM secureauth.authorizations a WHERE a.transaction_id=transactions.id
                    AND a.valid_until<=clock_timestamp()))
                """, id, owner);
        return load(id, owner);
    }

    private View load(UUID id, UUID owner) {
        return db.query("""
                SELECT t.*, coalesce(a.valid_until,t.expires_at) AS deadline
                FROM secureauth.transactions t LEFT JOIN secureauth.authorizations a ON a.transaction_id=t.id
                WHERE t.id=? AND t.user_id=? FOR UPDATE OF t
                """, (rs, n) -> {
            var p = new Payment(id, rs.getString("client_id"), owner, rs.getString("recipient"),
                    rs.getLong("amount_minor"), rs.getString("currency"), rs.getTimestamp("created_at").toInstant(),
                    rs.getTimestamp("expires_at").toInstant());
            if (!p.hash().equals(rs.getString("transaction_hash"))) {
                throw new ResponseStatusException(CONFLICT);
            }
            return new View(p, p.hash(), rs.getString("status"), null, rs.getTimestamp("deadline").toInstant());
        }, id, owner).stream().findFirst().orElseThrow(() -> new ResponseStatusException(NOT_FOUND));
    }

    private View check(UUID id, UUID owner, Payment expected, String state) {
        View view = load(id, owner);
        if (!view.payment().equals(expected) || !state.equals(view.status())
                || !Instant.now().isBefore(view.validUntil())) {
            throw new ResponseStatusException(CONFLICT);
        }
        return view;
    }

    private ChallengeContext binding(View view, UUID nonce) {
        return new ChallengeContext(view.payment().userId(), nonce, ChallengeContext.Purpose.TRANSACTION,
                view.payment().id(), view.transactionHash());
    }

    @Transactional
    public Start start(UUID id, Identity identity, Payment expected) throws IOException {
        View view = check(id, identity.userId(), expected, "PENDING");
        risk.evaluate(identity.userId(), expected.amountMinor());
        UUID nonce = UUID.randomUUID();
        var challenge = challenges.issue(binding(view, nonce));
        var request = passkeys.transactionRequest(identity.username(), challenge);
        return new Start(new Ceremony(id, nonce, challenge.id(), request.toJson(), challenge.expiresAt()), request.toCredentialsGetJson());
    }

    @Transactional
    public View authorize(UUID id, UUID owner, Payment expected, Ceremony ceremony, String assertion)
            throws IOException, AssertionFailedException {
        View view = check(id, owner, expected, "PENDING");
        if (ceremony == null || !id.equals(ceremony.id())) {
            throw new ResponseStatusException(CONFLICT);
        }
        Decision decision = risk.evaluate(owner, expected.amountMinor());
        var verified = passkeys.verify(ceremony.options(), assertion, ceremony.challengeId(),
                binding(view, ceremony.nonce()));
        transition(id, "PENDING", "AUTHORIZED");
        Instant until = Instant.now().plusSeconds(risk.lifetime(decision)).truncatedTo(ChronoUnit.MILLIS);
        if (until.isAfter(expected.expiresAt())) until = expected.expiresAt();
        db.update("""
                INSERT INTO secureauth.authorizations(id,transaction_id,user_id,credential_id,transaction_hash,risk_score,valid_until)
                VALUES (?,?,?,?,?,?,?)
                """, UUID.randomUUID(), id, owner, verified.credentialId(), view.transactionHash(),
                decision.score(), Timestamp.from(until));
        audit.append("TRANSACTION_AUTHORIZED", owner, "SUCCESS", id + " " + decision.summary());
        return new View(expected, view.transactionHash(), "AUTHORIZED", decision, until);
    }

    @Transactional
    public View reject(UUID id, UUID owner, Payment expected) {
        check(id, owner, expected, "PENDING");
        transition(id, "PENDING", "REJECTED");
        audit.append("TRANSACTION_REJECTED", owner, "REJECTED", id.toString());
        return new View(expected, expected.hash(), "REJECTED");
    }

    @Transactional
    public View consume(UUID id, Payment expected) {
        View view = check(id, expected.userId(), expected, "AUTHORIZED");
        transition(id, "AUTHORIZED", "CONSUMED");
        int count = db.update("""
                UPDATE secureauth.authorizations SET consumed_at=clock_timestamp()
                WHERE transaction_id=? AND user_id=? AND transaction_hash=? AND consumed_at IS NULL
                AND (valid_until IS NULL OR valid_until>clock_timestamp())
                """, id, expected.userId(), view.transactionHash());
        if (count != 1) {
            throw new ResponseStatusException(CONFLICT);
        }
        audit.append("AUTHORIZATION_CONSUMED", expected.userId(), "SUCCESS", id.toString());
        return new View(expected, view.transactionHash(), "CONSUMED", null, view.validUntil());
    }

    private void transition(UUID id, String from, String to) {
        if (db.update("""
                UPDATE secureauth.transactions SET status=?
                WHERE id=? AND status=? AND expires_at>clock_timestamp()
                """, to, id, from) != 1) {
            throw new ResponseStatusException(CONFLICT);
        }
    }
}
