package com.secureauth.config;

import com.secureauth.auth.PasskeyStore;
import com.secureauth.auth.PasskeyService.Identity;
import com.secureauth.user.User;
import com.secureauth.user.UserRepository;
import com.secureauth.credential.Credential;
import com.secureauth.credential.CredentialRepository;
import com.yubico.webauthn.RelyingParty;
import com.yubico.webauthn.data.RelyingPartyIdentity;
import java.util.Set;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.authorization.AuthorizationDecision;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.session.web.http.DefaultCookieSerializer;

@Configuration
class SecurityConfig {
    @Bean
    RelyingParty relyingParty(PasskeyStore store, @Value("${secureauth.browser-origin:http://localhost:8080}") String origin) {
        return RelyingParty.builder()
                .identity(RelyingPartyIdentity.builder().id("localhost").name("SecureAuth").build())
                .credentialRepository(store).origins(Set.of(origin))
                .validateSignatureCounter(true).build();
    }

    @Bean
    DefaultCookieSerializer cookies() {
        var cookie = new DefaultCookieSerializer();
        cookie.setSameSite("Strict");
        cookie.setUseHttpOnlyCookie(true);
        return cookie;
    }

    @Bean
    HttpSessionSecurityContextRepository contexts() {
        return new HttpSessionSecurityContextRepository();
    }

    @Bean
    SecurityFilterChain securityFilterChain(HttpSecurity http, HttpSessionSecurityContextRepository contexts,
            UserRepository users, CredentialRepository credentials,
            @Value("${BANK_CONSUME_TOKEN:}") String bankToken)
            throws Exception {
        String consume = "/api/v1/transactions/*/consume";
        return http.csrf(csrf -> csrf.ignoringRequestMatchers(consume))
            .securityContext(c -> c.securityContextRepository(contexts))
            .requestCache(cache -> cache.disable())
            .headers(h -> h.contentSecurityPolicy(c -> c.policyDirectives(
                    "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'")))
            .logout(l -> l.logoutUrl("/api/v1/auth/logout").logoutSuccessHandler((req, res, auth) -> res.setStatus(204)))
            .authorizeHttpRequests(requests -> requests
                .requestMatchers(HttpMethod.GET,
                        "/actuator/health", "/api/v1/auth/csrf").permitAll()
                .requestMatchers(HttpMethod.POST, "/api/v1/auth/register/options", "/api/v1/auth/register/verify",
                        "/api/v1/auth/login/options", "/api/v1/auth/login/verify").anonymous()
                .requestMatchers(HttpMethod.POST, consume).access((auth, ctx) -> {
                    String header = ctx.getRequest().getHeader("Authorization");
                    return new AuthorizationDecision(bankToken.matches("[a-f0-9]{64}") && header != null
                            && MessageDigest.isEqual(("Bearer " + bankToken).getBytes(StandardCharsets.UTF_8),
                                    header.getBytes(StandardCharsets.UTF_8)));
                })
                .requestMatchers(HttpMethod.GET, "/api/v1/admin/**").access((auth, ctx) ->
                    new AuthorizationDecision(auth.get().getPrincipal() instanceof Identity id
                        && users.findById(id.userId()).filter(u -> u.getRole() == User.Role.ADMIN).isPresent()
                        && credentials.existsByIdAndUserIdAndStatusAndUserStatus(id.credentialId(), id.userId(),
                            Credential.Status.ACTIVE, User.Status.ACTIVE)))
                .requestMatchers("/api/v1/transactions/**").authenticated()
                .requestMatchers("/api/v1/auth/me", "/api/v1/auth/session-check", "/api/v1/credentials", "/api/v1/credentials/*").authenticated()
                .anyRequest().denyAll())
            .build();
    }
}
