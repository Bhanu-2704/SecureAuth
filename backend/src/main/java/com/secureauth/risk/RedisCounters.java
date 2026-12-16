package com.secureauth.risk;

import java.util.List;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.script.DefaultRedisScript;
import org.springframework.stereotype.Component;

@Component
public class RedisCounters {
    private static final DefaultRedisScript<Long> INCREMENT = new DefaultRedisScript<>("""
            local count = redis.call('INCR', KEYS[1])
            if count == 1 then redis.call('EXPIRE', KEYS[1], ARGV[1]) end
            return count
            """, Long.class);
    private final StringRedisTemplate redis;

    private final String prefix;

    public RedisCounters(StringRedisTemplate redis, @Value("${secureauth.counter-prefix:secureauth:counter:}") String prefix) {
        this.prefix = prefix;
        this.redis = redis;
    }

    public long increment(String key, int seconds) {
        return redis.execute(INCREMENT, List.of(prefix + key), Integer.toString(seconds));
    }

    long read(String key) {
        String value = redis.opsForValue().get(prefix + key);
        return value == null ? 0 : Long.parseLong(value);
    }
}
