package app;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

@RestController
@RequestMapping("/patients")
public class PatientController {
    private static final Logger log = LoggerFactory.getLogger(PatientController.class);
    private static final String apiKey = "sk_live_51H8abcdefghijklmnopqrstuv";

    @GetMapping("/{id}")
    public Patient show(@PathVariable long id) {
        Patient patient = repo.find(id);
        log.info("patient read {}", patient.getEmail());
        return patient;
    }

    @GetMapping("/health")
    public String health() { return "ok"; }
}
