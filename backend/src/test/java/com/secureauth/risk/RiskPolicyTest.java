package com.secureauth.risk;

import org.junit.jupiter.api.Test;
import static org.assertj.core.api.Assertions.assertThat;
import static com.secureauth.risk.RiskPolicy.Level.*;

class RiskPolicyTest {
    private final RiskPolicy policy = new RiskPolicy(500000, 3, 40, 70, 60);

    @Test
    void combinesIndependentSignalsAtConfiguredBoundaries() {
        assertThat(policy.assess(false, false, 2, 499999).score()).isZero();
        assertThat(policy.assess(true, false, 0, 0).level()).isEqualTo(NORMAL);
        var elevated = policy.assess(true, false, 0, 500000);
        assertThat(elevated.score()).isEqualTo(50);
        assertThat(elevated.level()).isEqualTo(ELEVATED);
        assertThat(elevated.reasons()).hasSize(2);
        assertThat(policy.assess(true, true, 0, 500000).level()).isEqualTo(HIGH);
        var all = policy.assess(true, true, 3, 500000);
        assertThat(all.score()).isEqualTo(100);
        assertThat(all.reasons()).hasSize(4);
    }
}
