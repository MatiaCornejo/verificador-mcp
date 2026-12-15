package app;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

@RestController
@RequestMapping("/patients")
public class PatientController {
    private static final Logger log = LoggerFactory.getLogger(PatientController.class);

    @PreAuthorize("isAuthenticated()")
    @GetMapping("/{id}")
    public Patient show(@PathVariable long id) {
        log.info("patient read {}", id);
        return repo.find(id);
    }

    @GetMapping("/health")
    public String health() { return "ok"; }
}
