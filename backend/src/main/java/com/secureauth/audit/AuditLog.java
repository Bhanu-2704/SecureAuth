package com.secureauth.audit;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.sql.Timestamp;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.*;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Isolation;
import org.springframework.transaction.annotation.Transactional;

@Service
public class AuditLog {
    public record Event(long sequence, UUID id, String type, UUID userId, Instant createdAt,
                        String outcome, String metadata, String previousHash, String currentHash) {}
    public record Verification(boolean valid, long checked, Long firstInconsistent) {}
    private record Head(long sequence, String hash) {}

    private final JdbcTemplate db;
    private static final RowMapper<Event> EVENT = (rs, n) -> new Event(rs.getLong("sequence_number"),
            rs.getObject("id", UUID.class), rs.getString("event_type"), rs.getObject("user_id", UUID.class),
            rs.getTimestamp("created_at").toInstant(), rs.getString("outcome"), rs.getString("metadata"),
            rs.getString("previous_hash"), rs.getString("current_hash"));

    public AuditLog(JdbcTemplate db) {
        this.db = db;
    }

    private Head head(boolean lock) {
        return db.queryForObject("SELECT last_sequence,last_hash FROM secureauth.audit_head" +
                (lock ? " FOR UPDATE" : ""), (rs, n) -> new Head(rs.getLong(1), rs.getString(2)));
    }

    private static String hash(Event event) {
        try {
            var digest = MessageDigest.getInstance("SHA-256");
            for (String field : List.of("secureauth-audit-v1", Long.toString(event.sequence()), event.id().toString(),
                    event.type(), Objects.toString(event.userId(), ""), event.createdAt().toString(), event.outcome(),
                    event.metadata(), event.previousHash())) {
                byte[] bytes = field.getBytes(StandardCharsets.UTF_8);
                digest.update(java.nio.ByteBuffer.allocate(4).putInt(bytes.length).array());
                digest.update(bytes);
            }
            return HexFormat.of().formatHex(digest.digest());
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    // Only pass server-generated labels, reason codes and identifiers, never raw requests.
    @Transactional
    public void append(String type, UUID user, String outcome, String metadata) {
        Head head = head(true);
        Event event = new Event(head.sequence() + 1, UUID.randomUUID(), type, user,
                Instant.now().truncatedTo(ChronoUnit.MICROS), outcome, metadata, head.hash(), null);
        String current = hash(event);
        db.update("""
                INSERT INTO secureauth.audit_events
                (sequence_number,id,event_type,user_id,created_at,outcome,metadata,previous_hash,current_hash)
                VALUES (?,?,?,?,?,?,?,?,?)
                """, event.sequence(), event.id(), type, user, Timestamp.from(event.createdAt()), outcome,
                metadata, event.previousHash(), current);
        db.update("UPDATE secureauth.audit_head SET last_sequence=?,last_hash=?", event.sequence(), current);
    }

    public List<Event> recent(long before, int limit) {
        return db.query("SELECT * FROM secureauth.audit_events WHERE sequence_number < ? ORDER BY sequence_number DESC LIMIT ?",
                EVENT, before, Math.clamp(limit, 1, 100));
    }

    @Transactional(readOnly = true, isolation = Isolation.REPEATABLE_READ)
    public Verification verify() {
        Head head = head(false);
        long checked = 0;
        String previous = "0".repeat(64);
        while (true) {
            var page = db.query("SELECT * FROM secureauth.audit_events WHERE sequence_number > ? ORDER BY sequence_number LIMIT 500",
                    EVENT, checked);
            for (var event : page) {
                if (event.sequence() != checked + 1 || !previous.equals(event.previousHash())
                        || !hash(event).equals(event.currentHash())) {
                    return new Verification(false, checked, checked + 1);
                }
                previous = event.currentHash();
                checked++;
            }
            if (page.size() < 500) break;
        }
        if (checked != head.sequence() || !previous.equals(head.hash())) {
            return new Verification(false, checked, checked < head.sequence() ? checked + 1 : checked);
        }
        return new Verification(true, checked, null);
    }
}
