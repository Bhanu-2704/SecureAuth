package com.secureauth.admin;

import java.util.List;
import java.util.Map;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/v1/admin")
public class AdminController {
    private final JdbcTemplate db;

    public AdminController(JdbcTemplate db) {
        this.db = db;
    }

    @GetMapping("/statistics")
    Map<String, Object> statistics() {
        return db.queryForMap("""
                SELECT (SELECT count(*) FROM secureauth.users) AS users,
                       (SELECT count(*) FROM secureauth.credentials WHERE status='ACTIVE') AS passkeys,
                       count(*) FILTER (WHERE event_type='AUTHENTICATION_SUCCESS') AS successes,
                       count(*) FILTER (WHERE event_type='AUTHENTICATION_FAILURE') AS failures,
                       count(*) FILTER (WHERE event_type='HIGH_RISK') AS blocked,
                       (SELECT count(*) FROM secureauth.authorizations) AS approvals,
                       (SELECT count(*) FROM secureauth.transactions WHERE status='REJECTED') AS rejected
                FROM secureauth.audit_events
                """);
    }

    @GetMapping("/users")
    List<Map<String, Object>> users(@RequestParam(defaultValue = "0") int offset) {
        return db.queryForList("""
                SELECT u.username,u.role,u.status,u.created_at,
                       count(c.id) FILTER (WHERE c.status='ACTIVE') AS passkeys
                FROM secureauth.users u LEFT JOIN secureauth.credentials c ON c.user_id=u.id
                GROUP BY u.id ORDER BY u.created_at DESC,u.id LIMIT 25 OFFSET ?
                """, Math.max(offset, 0));
    }

    @GetMapping("/credentials")
    List<Map<String, Object>> credentials(@RequestParam(defaultValue = "0") int offset) {
        return db.queryForList("""
                SELECT c.id,u.username,c.status,c.created_at,c.last_used_at
                FROM secureauth.credentials c JOIN secureauth.users u ON u.id=c.user_id
                ORDER BY c.created_at DESC,c.id LIMIT 25 OFFSET ?
                """, Math.max(offset, 0));
    }

    @GetMapping("/transactions")
    List<Map<String, Object>> transactions(@RequestParam(defaultValue = "0") int offset) {
        return db.queryForList("""
                SELECT t.id,u.username,t.recipient,t.amount_minor,t.currency,t.created_at,a.risk_score,
                    CASE WHEN t.status IN ('PENDING','AUTHORIZED') AND coalesce(a.valid_until,t.expires_at)<=now()
                         THEN 'EXPIRED' ELSE t.status END AS status
                FROM secureauth.transactions t JOIN secureauth.users u ON u.id=t.user_id
                LEFT JOIN secureauth.authorizations a ON a.transaction_id=t.id
                ORDER BY t.created_at DESC,t.id LIMIT 25 OFFSET ?
                """, Math.max(offset, 0));
    }
}
