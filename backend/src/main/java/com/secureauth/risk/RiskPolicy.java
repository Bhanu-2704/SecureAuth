package com.secureauth.risk;

import java.io.Serializable;
import java.util.ArrayList;
import java.util.List;
import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties("secureauth.risk")
public record RiskPolicy(long largeAmountMinor, int failureThreshold, int elevated, int high, int elevatedSeconds) {
    public enum Level { NORMAL, ELEVATED, HIGH }
    public record Decision(int score, Level level, List<String> reasons) implements Serializable {
        public String summary() {
            return level + " score=" + score + " " + String.join(", ", reasons);
        }
    }

    public RiskPolicy {
        if (largeAmountMinor < 1 || failureThreshold < 1 || elevated < 1 || high <= elevated || high > 100
                || elevatedSeconds < 1 || elevatedSeconds >= 300) throw new IllegalArgumentException("Invalid risk policy");
    }

    public Decision assess(boolean unseen, boolean changedNetwork, long failures, long amountMinor) {
        int score = 0;
        List<String> reasons = new ArrayList<>();
        if (unseen) {
            score += 25;
            reasons.add("Unrecognized browser context");
        }
        if (changedNetwork) {
            score += 20;
            reasons.add("Network address changed");
        }
        if (failures >= failureThreshold) {
            score += 30;
            reasons.add("Repeated failed verification attempts");
        }
        if (amountMinor >= largeAmountMinor) {
            score += 25;
            reasons.add("Large transaction amount");
        }
        return new Decision(score, score >= high ? Level.HIGH : score >= elevated ? Level.ELEVATED : Level.NORMAL,
                List.copyOf(reasons));
    }
}
