package com.secureauth.risk;

import com.secureauth.audit.AuditLog;
import com.secureauth.auth.PasskeyService.Identity;
import jakarta.servlet.http.*;
import java.util.UUID;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.servlet.*;
import org.springframework.web.servlet.config.annotation.*;

@Configuration
@EnableConfigurationProperties({RiskPolicy.class, RequestLimits.Limits.class})
public class RequestLimits implements WebMvcConfigurer, HandlerInterceptor {
    @ConfigurationProperties("secureauth.limits")
    public record Limits(int windowSeconds, int login, int registration, int challenges, int transactions) {
        public Limits {
            if (Math.min(Math.min(login, registration), Math.min(challenges, transactions)) < 1 || windowSeconds < 1)
                throw new IllegalArgumentException("Invalid request limits");
        }
    }

    private final RedisCounters counters;
    private final Limits limits;
    private final AuditLog audit;

    public RequestLimits(RedisCounters counters, Limits limits, AuditLog audit) {
        this.counters = counters;
        this.limits = limits;
        this.audit = audit;
    }

    @Override
    public void addInterceptors(InterceptorRegistry registry) {
        registry.addInterceptor(this).addPathPatterns("/api/v1/auth/**", "/api/v1/transactions/**");
    }

    @Override
    public boolean preHandle(HttpServletRequest req, HttpServletResponse res, Object handler) {
        if (!req.getMethod().equals("POST")) return true;
        String route = String.valueOf(req.getAttribute(HandlerMapping.BEST_MATCHING_PATTERN_ATTRIBUTE));
        var auth = SecurityContextHolder.getContext().getAuthentication();
        UUID user = auth != null && auth.getPrincipal() instanceof Identity id ? id.userId() : null;
        String ip = RiskService.digest(req.getRemoteAddr());
        String scope = user == null ? ip : user.toString();
        boolean denied = (route.endsWith("/options") || route.endsWith("/challenge"))
                && exceeded("challenge", scope, limits.challenges());
        if (route.contains("/login/")) denied |= exceeded("login:" + route, ip, limits.login());
        if (route.contains("/register/")) denied |= exceeded("register:" + route, ip, limits.registration());
        if (route.contains("/transactions") && !route.endsWith("/consume")) {
            denied |= exceeded("transaction:" + route, scope, limits.transactions());
        }
        if (!denied) return true;
        audit.append("RATE_LIMIT", user, "DENIED", route);
        res.setStatus(429);
        res.setHeader("Retry-After", Integer.toString(limits.windowSeconds()));
        return false;
    }

    private boolean exceeded(String group, String scope, int max) {
        return counters.increment("rate:" + group + ":" + scope, limits.windowSeconds()) > max;
    }
}
