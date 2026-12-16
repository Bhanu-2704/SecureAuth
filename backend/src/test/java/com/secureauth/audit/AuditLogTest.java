package com.secureauth.audit;

import java.util.UUID;
import java.util.concurrent.*;
import java.util.stream.IntStream;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.transaction.annotation.Isolation;
import org.springframework.transaction.annotation.Transactional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
class AuditLogTest {
    @Autowired AuditLog audit;
    @Autowired JdbcTemplate db;
    @Autowired MockMvc mvc;

    @Test
    void anonymousReadersAreDenied() throws Exception {
        for (String endpoint : new String[]{"events", "verify"}) {
            mvc.perform(get("/api/v1/admin/audit/" + endpoint)).andExpect(status().isForbidden());
        }
    }

    @Test
    @Transactional(isolation = Isolation.REPEATABLE_READ)
    void identifiesFirstModifiedRecord() {
        assertThat(db.queryForObject("select current_database()", String.class)).isEqualTo("secureauth_test");
        audit.append("AUTHENTICATION_SUCCESS", UUID.randomUUID(), "SUCCESS", "test");
        long target = audit.recent(Long.MAX_VALUE, 1).getFirst().sequence();
        audit.append("AUTHENTICATION_FAILURE", null, "DENIED", "test");
        assertThat(audit.verify().valid()).isTrue();
        db.update("UPDATE secureauth.audit_events SET metadata='altered' WHERE sequence_number=?", target);
        assertThat(audit.verify().firstInconsistent()).isEqualTo(target);
    }

    @Test
    @Transactional(isolation = Isolation.REPEATABLE_READ)
    void detectsMissingTail() {
        assertThat(db.queryForObject("select current_database()", String.class)).isEqualTo("secureauth_test");
        audit.append("TAIL_TEST", null, "SUCCESS", "");
        long last = audit.recent(Long.MAX_VALUE, 1).getFirst().sequence();
        db.update("DELETE FROM secureauth.audit_events WHERE sequence_number=?", last);
        assertThat(audit.verify().firstInconsistent()).isEqualTo(last);
    }

    @Test
    void concurrentWritersProduceOneChain() throws Exception {
        long before = audit.verify().checked();
        try (var pool = Executors.newFixedThreadPool(8)) {
            var tasks = IntStream.range(0, 24).mapToObj(i -> pool.submit(() ->
                    audit.append("CONCURRENT_TEST", null, "SUCCESS", Integer.toString(i)))).toList();
            for (var task : tasks) task.get(15, TimeUnit.SECONDS);
        }
        assertThat(audit.verify()).isEqualTo(new AuditLog.Verification(true, before + 24, null));
    }
}
