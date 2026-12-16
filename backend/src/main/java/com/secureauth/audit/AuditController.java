package com.secureauth.audit;

import java.util.List;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/v1/admin/audit")
public class AuditController {
    private final AuditLog audit;

    public AuditController(AuditLog audit) {
        this.audit = audit;
    }

    @GetMapping("/events")
    List<AuditLog.Event> events(@RequestParam(defaultValue = "9223372036854775807") long before,
                                @RequestParam(defaultValue = "50") int limit) {
        return audit.recent(before, limit);
    }

    @GetMapping("/verify")
    AuditLog.Verification verify() {
        return audit.verify();
    }
}
