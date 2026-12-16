package com.secureauth;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.web.servlet.MockMvc;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest
@AutoConfigureMockMvc
class PasskeyHttpTest {
    @Autowired MockMvc mvc;
    @Autowired ObjectMapper json;
    private final String auth = "/api/v1/auth/";

    @Test
    void requiresAuthenticationAndCsrf() throws Exception {
        mvc.perform(get(auth + "me")).andExpect(status().isForbidden());
        mvc.perform(get("/api/v1/credentials")).andExpect(status().isForbidden());
        mvc.perform(post(auth + "login/options")).andExpect(status().isForbidden());
        mvc.perform(post(auth + "logout")).andExpect(status().isForbidden());
    }

    @Test
    void requiresDiscoverableVerifiedPasskeysAndRejectsInvalidResponses() throws Exception {
        var response = mvc.perform(get(auth + "csrf")).andExpect(status().isOk()).andReturn().getResponse();
        Cookie session = response.getCookie("SESSION");
        assertThat(session).isNotNull();
        String token = json.readTree(response.getContentAsString()).get("token").asText();
        for (String operation : new String[]{"register", "login"}) {
            var options = mvc.perform(post(auth + operation + "/options").cookie(session)
                    .header("X-CSRF-TOKEN", token).contentType("application/json").content("{\"username\":\"test-passkey\"}"))
                    .andExpect(status().isOk()).andReturn().getResponse();
            JsonNode key = json.readTree(options.getContentAsString()).get("publicKey");
            assertThat(key.get("challenge").asText()).hasSize(43);
            if (operation.equals("register")) {
                assertThat(key.at("/rp/id").asText()).isEqualTo("localhost");
                assertThat(key.at("/authenticatorSelection/residentKey").asText()).isEqualTo("required");
                assertThat(key.at("/authenticatorSelection/userVerification").asText()).isEqualTo("required");
            } else {
                assertThat(key.get("rpId").asText()).isEqualTo("localhost");
                assertThat(key.get("userVerification").asText()).isEqualTo("required");
            }
            mvc.perform(post(auth + operation + "/verify").cookie(session).header("X-CSRF-TOKEN", token)
                    .contentType("application/json").content("{}")).andExpect(status().isBadRequest());
            mvc.perform(get(auth + "me").cookie(session)).andExpect(status().isForbidden());
        }
        mvc.perform(post(auth + "logout").cookie(session).header("X-CSRF-TOKEN", token))
                .andExpect(status().isNoContent());
    }
}
