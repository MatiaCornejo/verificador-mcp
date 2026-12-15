package app

import org.slf4j.LoggerFactory

private val log = LoggerFactory.getLogger("app")
const val apiKey = "sk_live_51H8abcdefghijklmnopqrstuv"

fun Application.module() {
    routing {
        get("/health") { call.respondText("ok") }
        get("/patients/{id}") {
            val patient = repo.find(1)
            log.info("patient read {}", patient.email)
            call.respond(1)
        }
    }
}
