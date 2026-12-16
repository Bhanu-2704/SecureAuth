package com.secureauth;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.web.servlet.MockMvc;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest
@AutoConfigureMockMvc
class FoundationTest {
    @Test
    void usesMigratedSchema(@Autowired JdbcTemplate jdbc) {
        assertThat(jdbc.queryForObject("select current_schema()", String.class)).isEqualTo("secureauth");
    }

    @Test
    void redisResponds(@Autowired StringRedisTemplate redis) {
        try (var connection = redis.getRequiredConnectionFactory().getConnection()) {
            assertThat(connection.ping()).isEqualTo("PONG");
        }
    }

    @Test
    void onlyHealthIsPublic(@Autowired MockMvc mvc) throws Exception {
        mvc.perform(get("/actuator/health")).andExpect(status().isOk())
            .andExpect(content().json("{\"status\":\"UP\"}", true));
        mvc.perform(get("/actuator/env")).andExpect(status().isForbidden());
    }
}
