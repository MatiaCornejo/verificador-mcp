package app

import org.slf4j.LoggerFactory

private val log = LoggerFactory.getLogger("app")

fun Application.module() {
    routing {
        get("/health") { call.respondText("ok") }
        authenticate("jwt") {
            get("/patients/{id}") {
                log.info("patient read {}", call.parameters["id"])
                call.respond(1)
            }
        }
    }
}
