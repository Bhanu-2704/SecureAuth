package com.secureauth.risk;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.secureauth.audit.AuditLog;
import java.time.Duration;
import java.util.*;
import java.util.concurrent.*;
import java.util.stream.IntStream;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.web.servlet.MockMvc;

import static org.assertj.core.api.Assertions.assertThat;
import static org.awaitility.Awaitility.await;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest(properties = {"secureauth.limits.login=2", "secureauth.limits.registration=2",
        "secureauth.limits.challenges=3", "secureauth.challenge-ttl=50ms"})
@AutoConfigureMockMvc
class RateLimitTest {
    @Autowired MockMvc mvc;
    @Autowired ObjectMapper json;
    @Autowired AuditLog audit;
    @Autowired RedisCounters counters;

    @Test
    void concurrentIncrementsAreAtomicAndExpire() throws Exception {
        String key = UUID.randomUUID().toString();
        try (var pool = Executors.newFixedThreadPool(8)) {
            var futures = IntStream.range(0, 24).mapToObj(i -> pool.submit(() -> counters.increment(key, 2))).toList();
            Set<Long> unique = new HashSet<>();
            for (var future : futures) unique.add(future.get(5, TimeUnit.SECONDS));
            assertThat(unique).hasSize(24);
            assertThat(counters.read(key)).isEqualTo(24);
        }
        await().atMost(Duration.ofSeconds(5)).until(() -> counters.read(key) == 0);
    }

    @Test
    void limitsLoginRegistrationAndSharedChallengeGeneration() throws Exception {
        var csrf = mvc.perform(get("/api/v1/auth/csrf")).andReturn().getResponse();
        String token = json.readTree(csrf.getContentAsString()).get("token").asText();
        for (String path : List.of("login", "register")) {
            for (int i = 1; i <= 3; i++) {
                var result = mvc.perform(post("/api/v1/auth/" + path + "/options")
                        .cookie(csrf.getCookie("SESSION")).header("X-CSRF-TOKEN", token)
                        .with(req -> { req.setRemoteAddr("192.0.2." + (path.equals("login") ? 1 : 2)); return req; })
                        .contentType("application/json").content("{\"username\":\"limit-test\"}"));
                result.andExpect(status().is(i <= 2 ? 200 : 429));
                if (i == 3) result.andExpect(header().exists("Retry-After"));
            }
        }
        mvc.perform(post("/api/v1/auth/register/options").cookie(csrf.getCookie("SESSION"))
                .header("X-CSRF-TOKEN", token).with(req -> { req.setRemoteAddr("192.0.2.1"); return req; })
                .contentType("application/json").content("{\"username\":\"limit-test\"}"))
                .andExpect(status().isTooManyRequests());
        assertThat(audit.recent(Long.MAX_VALUE, 1).getFirst().type()).isEqualTo("RATE_LIMIT");
    }

    @Test
    void expiredAndRepeatedCeremoniesLeaveFailureEvidence() throws Exception {
        var csrf = mvc.perform(get("/api/v1/auth/csrf")).andReturn().getResponse();
        String token = json.readTree(csrf.getContentAsString()).get("token").asText();
        mvc.perform(post("/api/v1/auth/login/options").cookie(csrf.getCookie("SESSION"))
                .header("X-CSRF-TOKEN", token)).andExpect(status().isOk());
        TimeUnit.MILLISECONDS.sleep(100);
        for (int i = 0; i < 2; i++) {
            mvc.perform(post("/api/v1/auth/login/verify").cookie(csrf.getCookie("SESSION"))
                    .header("X-CSRF-TOKEN", token).contentType("application/json").content("{}"))
                    .andExpect(status().isBadRequest());
        }
        assertThat(audit.recent(Long.MAX_VALUE, 4)).extracting(AuditLog.Event::type)
                .containsExactly("AUTHENTICATION_FAILURE", "REPLAY_ATTEMPT", "AUTHENTICATION_FAILURE", "CHALLENGE_EXPIRED");
    }
}
