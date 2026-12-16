package com.secureauth.transaction;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.secureauth.auth.PasskeyService.Identity;
import com.secureauth.credential.CredentialRepository;
import com.secureauth.user.RegistrationService;
import jakarta.servlet.http.Cookie;
import java.nio.ByteBuffer;
import java.security.*;
import java.security.interfaces.ECPublicKey;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.*;
import java.util.stream.IntStream;
import org.junit.jupiter.api.*;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.web.server.ResponseStatusException;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(properties = {"secureauth.limits.transactions=8", "BANK_CONSUME_TOKEN=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"})
@AutoConfigureMockMvc
class TransactionTest {
    @Autowired com.secureauth.audit.AuditLog audit;
    @Autowired TransactionService service;
    @Autowired RegistrationService registration;
    @Autowired CredentialRepository credentials;
    @Autowired JdbcTemplate db;
    @Autowired ObjectMapper json;
    @Autowired MockMvc mvc;
    @Value("${BANK_CONSUME_TOKEN}") String token;
    private Identity owner;
    private Payment payment;
    private KeyPair keys;
    private UUID handle;
    private final byte[] credentialId = new byte[32];

    @BeforeEach
    void setup() throws Exception {
        var generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new java.security.spec.ECGenParameterSpec("secp256r1"));
        keys = generator.generateKeyPair();
        new SecureRandom().nextBytes(credentialId);
        // Test-only ES256 COSE public key. The production verifier checks every signature.
        byte[] point = ((ECPublicKey) keys.getPublic()).getEncoded();
        var cose = ByteBuffer.allocate(77).put(HexFormat.of().parseHex("a5010203262001215820"))
                .put(point, point.length - 64, 32).put(HexFormat.of().parseHex("225820"))
                .put(point, point.length - 32, 32).array();
        var user = registration.registerNewUser("tx-" + UUID.randomUUID(), credentialId, cose, 0);
        handle = user.getUserHandle();
        owner = new Identity(user.getId(), credentials.findActive(user.getId(), credentialId).orElseThrow().getId(),
                user.getUsername());
        payment = service.create(owner.userId(), "rahul", 100000, "INR").payment();
    }

    @AfterEach
    void cleanup() {
        if (owner == null) return;
        for (String table : List.of("authorizations", "transactions", "credentials")) {
            db.update("DELETE FROM secureauth." + table + " WHERE user_id=?", owner.userId());
        }
        db.update("DELETE FROM secureauth.users WHERE id=?", owner.userId());
    }

    private String encode(byte[] data) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(data);
    }

    private String sign(String options, int flags) throws Exception {
        String challenge = json.readTree(options).at("/publicKey/challenge").asText();
        var client = json.writeValueAsBytes(Map.of("challenge", challenge, "type", "webauthn.get",
                "origin", "http://localhost:8080"));
        var digest = MessageDigest.getInstance("SHA-256");
        var data = ByteBuffer.allocate(37).put(digest.digest("localhost".getBytes(UTF_8)))
                .put((byte) flags).putInt(0).array();
        var signature = Signature.getInstance("SHA256withECDSA");
        signature.initSign(keys.getPrivate());
        signature.update(data);
        signature.update(digest.digest(client));
        var user = ByteBuffer.allocate(16).putLong(handle.getMostSignificantBits())
                .putLong(handle.getLeastSignificantBits()).array();
        return json.writeValueAsString(Map.of("id", encode(credentialId), "rawId", encode(credentialId),
                "type", "public-key", "clientExtensionResults", Map.of(), "response",
                Map.of("clientDataJSON", encode(client), "authenticatorData", encode(data),
                        "signature", encode(signature.sign()), "userHandle", encode(user))));
    }

    private void approve() throws Exception {
        var start = service.start(payment.id(), owner, payment);
        String response = sign(start.browserJson(), 5);
        assertThat(service.authorize(payment.id(), owner.userId(), payment, start.ceremony(), response).status())
                .isEqualTo("AUTHORIZED");
        assertThatThrownBy(() -> service.authorize(payment.id(), owner.userId(), payment, start.ceremony(), response))
                .isInstanceOf(ResponseStatusException.class);
    }

    private Payment modified(UUID user, String recipient, long amount, String currency) {
        return new Payment(payment.id(), payment.clientId(), user, recipient, amount, currency,
                payment.createdAt(), payment.expiresAt());
    }

    @Test
    void rejectsTamperingBeforeAndAfterApproval() throws Exception {
        var start = service.start(payment.id(), owner, payment);
        String response = sign(start.browserJson(), 5);
        var changes = List.of(modified(owner.userId(), "other", 100000, "INR"),
                modified(owner.userId(), "rahul", 100001, "INR"), modified(owner.userId(), "rahul", 100000, "USD"),
                modified(UUID.randomUUID(), "rahul", 100000, "INR"));
        for (var changed : changes) {
            assertThat(changed.hash()).isNotEqualTo(payment.hash());
            assertThatThrownBy(() -> service.authorize(payment.id(), owner.userId(), changed, start.ceremony(), response))
                    .isInstanceOf(ResponseStatusException.class);
        }
        assertThatThrownBy(() -> service.get(payment.id(), UUID.randomUUID())).isInstanceOf(ResponseStatusException.class);
        assertThatThrownBy(() -> db.update("UPDATE secureauth.transactions SET amount_minor=22 WHERE id=?", payment.id()))
                .isInstanceOf(org.springframework.dao.DataAccessException.class);
        approve();
        for (var changed : changes) {
            assertThatThrownBy(() -> service.consume(payment.id(), changed)).isInstanceOf(ResponseStatusException.class);
        }
        assertThat(service.consume(payment.id(), payment).status()).isEqualTo("CONSUMED");
        assertThatThrownBy(() -> service.consume(payment.id(), payment)).isInstanceOf(ResponseStatusException.class);
    }

    @Test
    void rejectsWrongChallengeAndMissingUserVerification() throws Exception {
        var first = service.start(payment.id(), owner, payment);
        var second = service.start(payment.id(), owner, payment);
        for (var invalid : List.of(sign(first.browserJson(), 5), sign(second.browserJson(), 1))) {
            assertThatThrownBy(() -> service.authorize(payment.id(), owner.userId(), payment, second.ceremony(), invalid))
                    .isInstanceOf(com.yubico.webauthn.exception.AssertionFailedException.class);
        }
        assertThat(service.get(payment.id(), owner.userId()).status()).isEqualTo("PENDING");
    }

    @Test
    void concurrentConsumersHaveOneWinner() throws Exception {
        approve();
        var barrier = new CyclicBarrier(12);
        try (var pool = Executors.newFixedThreadPool(12)) {
            var results = IntStream.range(0, 12).mapToObj(i -> pool.submit(() -> {
                barrier.await(10, TimeUnit.SECONDS);
                try {
                    return service.consume(payment.id(), payment).status().equals("CONSUMED");
                } catch (ResponseStatusException e) {
                    assertThat(e.getStatusCode().value()).isEqualTo(409);
                    return false;
                }
            })).toList();
            int winners = 0;
            for (var result : results) if (result.get(15, TimeUnit.SECONDS)) winners++;
            assertThat(winners).isOne();
        }
        assertThat(db.queryForObject("SELECT count(*) FROM secureauth.authorizations WHERE transaction_id=? AND consumed_at IS NOT NULL",
                Integer.class, payment.id())).isOne();
    }

    @Test
    void rejectsInvalidTransitionsAndExpiry() {
        assertThatThrownBy(() -> service.consume(payment.id(), payment)).isInstanceOf(ResponseStatusException.class);
        service.reject(payment.id(), owner.userId(), payment);
        assertThatThrownBy(() -> service.start(payment.id(), owner, payment)).isInstanceOf(ResponseStatusException.class);
        var past = Instant.now().truncatedTo(java.time.temporal.ChronoUnit.MILLIS).minusSeconds(400);
        var p = new Payment(UUID.randomUUID(), "abc-bank", owner.userId(), "rahul", 1, "INR", past, past.plusSeconds(300));
        db.update("INSERT INTO secureauth.transactions VALUES (?,?,?,?,?,?,?,?,?,DEFAULT)", p.id(), p.clientId(),
                p.userId(), p.recipient(), p.amountMinor(), p.currency(), p.hash(), java.sql.Timestamp.from(p.createdAt()),
                java.sql.Timestamp.from(p.expiresAt()));
        assertThat(service.get(p.id(), owner.userId()).status()).isEqualTo("EXPIRED");
        assertThatThrownBy(() -> service.start(p.id(), owner, p)).isInstanceOf(ResponseStatusException.class);
    }

    @Test
    void onlyBankMayConsume() throws Exception {
        approve();
        String path = "/api/v1/transactions/" + payment.id() + "/consume";
        String body = json.writeValueAsString(payment);
        mvc.perform(post(path).contentType("application/json").content(body)).andExpect(status().isForbidden());
        mvc.perform(post(path).header("Authorization", "Bearer incorrect").contentType("application/json")
                .content(body)).andExpect(status().isForbidden());
        for (int expected : new int[]{200, 409}) {
            mvc.perform(post(path).header("Authorization", "Bearer " + token).contentType("application/json")
                    .content(body)).andExpect(status().is(expected));
        }
    }

    @Test
    void signedInHttpFlowRequiresFreshAssertionAndBankCredential() throws Exception {
        String auth = "/api/v1/auth/";
        String base = "/api/v1/transactions";
        var csrf = mvc.perform(get(auth + "csrf")).andReturn().getResponse();
        Cookie anonymous = csrf.getCookie("SESSION");
        String first = json.readTree(csrf.getContentAsString()).get("token").asText();
        var login = mvc.perform(post(auth + "login/options").cookie(anonymous).header("X-CSRF-TOKEN", first))
                .andExpect(status().isOk()).andReturn().getResponse();
        String loginAssertion = sign(login.getContentAsString(), 5);
        var signedIn = mvc.perform(post(auth + "login/verify").cookie(anonymous).header("X-CSRF-TOKEN", first)
                .contentType("application/json").content(loginAssertion)).andExpect(status().isOk())
                .andReturn().getResponse();
        Cookie session = Arrays.stream(signedIn.getCookies()).filter(c -> !c.getValue().isEmpty())
                .findFirst().orElseThrow();
        var fresh = mvc.perform(get(auth + "csrf").cookie(session)).andReturn().getResponse();
        String header = json.readTree(fresh.getContentAsString()).get("token").asText();
        String draft = "{\"recipient\":\"rahul\",\"amountMinor\":100000,\"currency\":\"INR\"}";
        for (String invalid : List.of(draft.replace("100000", "1.25"), draft.replace("100000", "\"100000\""),
                draft.replace("100000", "1,\"amountMinor\":2"), draft.replace("}", ",\"status\":\"AUTHORIZED\"}"))) {
            mvc.perform(post(base).cookie(session).header("X-CSRF-TOKEN", header)
                    .contentType("application/json").content(invalid)).andExpect(status().isBadRequest());
        }
        var created = mvc.perform(post(base).cookie(session).header("X-CSRF-TOKEN", header)
                .contentType("application/json").content(draft)).andExpect(status().isCreated()).andReturn().getResponse();
        var details = json.readTree(created.getContentAsString()).get("payment");
        String path = base + "/" + details.get("id").asText();
        for (boolean reuseLogin : List.of(true, false)) {
            var challenge = mvc.perform(post(path + "/challenge").cookie(session).header("X-CSRF-TOKEN", header)
                    .contentType("application/json").content(details.toString())).andExpect(status().isOk())
                    .andReturn().getResponse();
            String assertion = reuseLogin ? loginAssertion : sign(challenge.getContentAsString(), 5);
            String body = json.writeValueAsString(Map.of("payment", details, "assertion", json.readTree(assertion)));
            mvc.perform(post(path + "/authorize").cookie(session).header("X-CSRF-TOKEN", header)
                    .contentType("application/json").content(body)).andExpect(status().is(reuseLogin ? 400 : 200));
        }
        mvc.perform(post(path + "/consume").cookie(session).header("X-CSRF-TOKEN", header)
                .contentType("application/json").content(details.toString())).andExpect(status().isForbidden());
        String large = draft.replace("100000", "500000");
        var elevated = mvc.perform(post(base).cookie(session).header("X-CSRF-TOKEN", header)
                .contentType("application/json").content(large)).andExpect(status().isCreated()).andReturn().getResponse();
        var view = json.readTree(elevated.getContentAsString());
        assertThat(view.at("/risk/level").asText()).isEqualTo("ELEVATED");
        assertThat(java.time.Duration.between(Instant.parse(view.at("/payment/createdAt").asText()),
                Instant.parse(view.at("/validUntil").asText())).toSeconds()).isEqualTo(60);
        for (int i = 0; i < 2; i++) {
            mvc.perform(post(path + "/authorize").cookie(session).header("X-CSRF-TOKEN", header)
                    .contentType("application/json").content("{}")).andExpect(status().isBadRequest());
        }
        mvc.perform(post(base).cookie(session).header("X-CSRF-TOKEN", header)
                .contentType("application/json").content(large)).andExpect(status().isForbidden())
                .andExpect(org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath("$.risk.level").value("HIGH"));
        assertThat(audit.recent(Long.MAX_VALUE, 1).getFirst().type()).isEqualTo("HIGH_RISK");
        for (int i = 0; i < 5; i++) {
            mvc.perform(post(path + "/authorize").cookie(session).header("X-CSRF-TOKEN", header)
                    .contentType("application/json").content("{}")).andExpect(status().is(i < 4 ? 400 : 429));
        }
        String admin = "/api/v1/admin/audit/";
        for (String route : List.of("users", "statistics", "credentials", "transactions")) {
            mvc.perform(get("/api/v1/admin/" + route).cookie(session)).andExpect(status().isForbidden());
        }
        mvc.perform(get(admin + "verify").cookie(session)).andExpect(status().isForbidden());
        db.update("UPDATE secureauth.users SET role='ADMIN' WHERE id=?", owner.userId());
        for (String route : List.of("users", "statistics", "credentials", "transactions")) {
            mvc.perform(get("/api/v1/admin/" + route).cookie(session)).andExpect(status().isOk());
        }
        mvc.perform(get(admin + "verify").cookie(session)).andExpect(status().isOk())
                .andExpect(org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath("$.valid").value(true));
        mvc.perform(get(admin + "events?limit=1").cookie(session)).andExpect(status().isOk());
        db.update("UPDATE secureauth.users SET role='USER' WHERE id=?", owner.userId());
        mvc.perform(get(admin + "events").cookie(session)).andExpect(status().isForbidden());
        mvc.perform(post(auth + "logout").cookie(session).header("X-CSRF-TOKEN", header))
                .andExpect(status().isNoContent());
    }
}
