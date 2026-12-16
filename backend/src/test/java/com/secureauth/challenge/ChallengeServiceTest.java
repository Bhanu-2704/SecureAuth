package com.secureauth.challenge;

import java.time.Duration;
import java.util.Base64;
import java.util.UUID;
import java.util.concurrent.*;
import java.util.stream.IntStream;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.data.redis.core.StringRedisTemplate;

import static com.secureauth.challenge.ChallengeContext.Purpose.*;
import static java.util.UUID.randomUUID;
import static org.assertj.core.api.Assertions.assertThat;
import static org.awaitility.Awaitility.await;

@SpringBootTest
@AutoConfigureMockMvc
class ChallengeServiceTest {
    @Autowired ChallengeService service;
    @Autowired StringRedisTemplate redis;
    private final UUID user = randomUUID();
    private final UUID ceremony = randomUUID();
    private final ChallengeContext context = new ChallengeContext(user, ceremony, AUTHENTICATION, null, null);

    @Test
    void generatesIndependentRandomValuesAndRejectsReplay() {
        Challenge first = service.issue(context);
        Challenge second = service.issue(context);
        assertThat(Base64.getUrlDecoder().decode(first.base64Url())).hasSize(32);
        assertThat(second.base64Url()).isNotEqualTo(first.base64Url());
        assertThat(second.id()).isNotEqualTo(first.id());
        assertThat(service.consume(randomUUID(), context)).isEmpty();
        assertThat(service.consume(first.id(), context)).contains(first);
        assertThat(service.consume(first.id(), context)).isEmpty();
        assertThat(service.consume(second.id(), context)).contains(second);
    }

    @Test
    void wrongBindingsDoNotBurnChallenge() {
        UUID id = service.issue(context).id();
        assertThat(service.consume(id, new ChallengeContext(randomUUID(), ceremony, AUTHENTICATION, null, null))).isEmpty();
        assertThat(service.consume(id, new ChallengeContext(user, randomUUID(), AUTHENTICATION, null, null))).isEmpty();
        assertThat(service.consume(id, new ChallengeContext(user, ceremony, REGISTRATION, null, null))).isEmpty();
        assertThat(service.consume(id, context)).isPresent();
    }

    @Test
    void bindsTransactionAndDigest() {
        UUID tx = randomUUID();
        String hash = "a".repeat(64);
        var binding = new ChallengeContext(user, ceremony, TRANSACTION, tx, hash);
        UUID id = service.issue(binding).id();
        assertThat(service.consume(id, new ChallengeContext(user, ceremony, TRANSACTION, randomUUID(), hash))).isEmpty();
        assertThat(service.consume(id, new ChallengeContext(user, ceremony, TRANSACTION, tx, "b".repeat(64)))).isEmpty();
        assertThat(service.consume(id, binding)).isPresent();
    }

    @Test
    void redisExpiresKeyWithoutConsumption() {
        var shortLived = new ChallengeService(redis, Duration.ofMillis(500));
        UUID id = shortLived.issue(context).id();
        String key = ChallengeService.key(id, context);
        assertThat(redis.getExpire(key, TimeUnit.MILLISECONDS)).isBetween(1L, 500L);
        await().atMost(Duration.ofSeconds(4)).until(() -> !redis.hasKey(key));
        assertThat(shortLived.consume(id, context)).isEmpty();
    }

    @Test
    void exactlyOneConcurrentConsumerWins() throws Exception {
        UUID id = service.issue(context).id();
        var barrier = new CyclicBarrier(16);
        try (var pool = Executors.newFixedThreadPool(16)) {
            var attempts = IntStream.range(0, 16).mapToObj(i -> pool.submit(() -> {
                barrier.await(5, TimeUnit.SECONDS);
                return service.consume(id, context).isPresent();
            })).toList();
            int winners = 0;
            for (var attempt : attempts) {
                if (attempt.get(10, TimeUnit.SECONDS)) {
                    winners++;
                }
            }
            assertThat(winners).isOne();
        }
    }
}
