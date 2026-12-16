package com.secureauth.risk;

import com.secureauth.risk.RiskPolicy.Decision;
import jakarta.servlet.http.HttpServletRequest;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.*;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Service;
import org.springframework.web.context.request.*;

@Service
public class RiskService {
    public static class Blocked extends RuntimeException {
        public final UUID user;
        public final Decision decision;

        Blocked(UUID user, Decision decision) {
            this.user = user;
            this.decision = decision;
        }
    }

    private final StringRedisTemplate redis;
    private final RedisCounters counters;
    private final RiskPolicy policy;

    public RiskService(StringRedisTemplate redis, RedisCounters counters, RiskPolicy policy) {
        this.redis = redis;
        this.counters = counters;
        this.policy = policy;
    }

    private HttpServletRequest request() {
        return RequestContextHolder.getRequestAttributes() instanceof ServletRequestAttributes attrs
                ? attrs.getRequest() : null;
    }

    static String digest(String value) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
                    .digest(value.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    private String browser(HttpServletRequest req) {
        return digest(Objects.toString(req.getHeader("User-Agent"), "") + "\n"
                + Objects.toString(req.getHeader("Accept-Language"), ""));
    }

    public void failed(UUID user) {
        var req = request();
        if (req != null) counters.increment("failed-ip:" + digest(req.getRemoteAddr()), 300);
        if (user != null) counters.increment("failed-user:" + user, 300);
    }

    public Decision evaluate(UUID user, long amount) {
        var req = request();
        long failures = counters.read("failed-user:" + user);
        boolean unseen = false;
        boolean changed = false;
        if (req != null) {
            String ip = digest(req.getRemoteAddr());
            failures = Math.max(failures, counters.read("failed-ip:" + ip));
            unseen = !redis.hasKey("secureauth:browser:" + user + ":" + browser(req));
            String known = redis.opsForValue().get("secureauth:network:" + user);
            changed = known != null && !known.equals(ip);
            var session = req.getSession(false);
            if (session != null && session.getAttribute("loginSignals") instanceof Set<?> signals) {
                unseen |= signals.contains("browser");
                changed |= signals.contains("network");
            }
        }
        Decision decision = policy.assess(unseen, changed, failures, amount);
        if (decision.level() == RiskPolicy.Level.HIGH) throw new Blocked(user, decision);
        return decision;
    }

    public void remember(UUID user, Decision decision) {
        var req = request();
        Set<String> signals = new HashSet<>();
        String key = "secureauth:browser:" + user + ":" + browser(req);
        String network = "secureauth:network:" + user;
        if (!redis.hasKey(key)) signals.add("browser");
        String previous = redis.opsForValue().get(network);
        String ip = digest(req.getRemoteAddr());
        if (previous != null && !previous.equals(ip)) signals.add("network");
        req.getSession().setAttribute("loginSignals", signals);
        req.getSession().setAttribute("loginRisk", decision);
        redis.opsForValue().set(key, "1", Duration.ofDays(30));
        redis.opsForValue().set(network, ip, Duration.ofDays(30));
    }

    public int lifetime(Decision decision) {
        return decision.level() == RiskPolicy.Level.ELEVATED ? policy.elevatedSeconds() : 300;
    }
}
