"""Fase 2: paquetes de patrones por lenguaje y reglas que los consumen (fixtures sintéticos, varias pilas)."""
import json
from pathlib import Path

from helpers import make_target
from verificador_mcp.catalog import Catalog
from verificador_mcp.readers.code import analyze
from verificador_mcp.readers.code.observations import is_test_path
from verificador_mcp.runner import run_check

CAT = Catalog(Path(__file__).resolve().parents[2] / "catalogs" / "CATALOGO_VALIDACIONES_MCP.json")
PII = {"field_keywords": [{"keyword": "email", "pii_type": "EMAIL", "confidence": "media"}, {"keyword": "phone", "pii_type": "PHONE", "confidence": "media"}],
       "patterns": {}, "allowlist": {}}


def model(files):
    return analyze([(k, v.encode() if isinstance(v, str) else v) for k, v in files.items()])


def go(tmp, check, app, reference=None):
    ref = {"PII": PII}
    ref.update(reference or {})
    p, r = make_target(tmp, app=app, reference=ref, evidence={"x.txt": "x"})
    res, cases, _ = run_check(p, r, check, CAT)
    return res, cases


def st(cases, rule):
    return [(c.status.value, c.observed) for c in cases if c.rule_id == rule]


# ---------------------------------------------------------------- paquetes
PY = '''
import logging
from fastapi import APIRouter, Depends
from dataclasses import dataclass
from pydantic import BaseModel
logger = logging.getLogger(__name__)
router = APIRouter()
class Customer(BaseModel):
    email: str
    age: int = 0
@dataclass
class Row:
    phone: str
@router.get("/c/{i}")
async def one(i: int, user=Depends(get_current_user)):
    logger.info(f"c {i} {user.email}")
@router.delete("/open")
async def bad(): print(row)
@app.route("/f", methods=["POST", "PUT"])
@login_required
def flask_view(): pass
'''


def test_python_pack_models_routes_logs_and_skips_stdlib():
    m = model({"svc/api.py": PY})
    assert {(d.model, d.field) for d in m.dtos} == {("Customer", "email"), ("Customer", "age"), ("Row", "phone")}
    routes = {(r.method, r.path): r.markers for r in m.routes}
    assert routes[("GET", "/c/{i}")] == ("get_current_user",) and routes[("DELETE", "/open")] == ()
    assert routes[("POST/PUT", "/f")] == ("login_required",)
    logs = {x.callee: x for x in m.logs}
    assert "email" in logs["logger.info"].names and logs["print"].whole_objects == ("row",)
    assert {p.name for p in m.packages} == {"fastapi", "pydantic"}  # logging/dataclasses son biblioteca estándar
    assert model({"broken.py": "def (:"}).unparsed == ["broken.py"]


TS = '''
import express from "express";
import { z } from "zod";
const Signup = z.object({ email: z.string(), age: z.number() });
interface Profile { email: string; phone?: string }
app.use(authMiddleware);
app.get("/users/:id", requireAuth, (req, res) => { console.log("u", req.body.email, user); });
@Controller("orders")
class OrdersController {
  @UseGuards(JwtGuard)
  @Get(":id")
  one() {}
  @Post()
  create() {}
}
'''


def test_js_ts_pack_express_nest_zod_interface_and_logs():
    m = model({"srv/server.ts": TS, "src/routes/api/items/[id]/+server.ts": "export const GET = async ({ locals }) => { if (!locals.user) return; };\nexport async function DELETE() {}"})
    assert {(d.model, d.field, d.framework) for d in m.dtos} >= {("Signup", "email", "zod"), ("Profile", "phone", "typescript-interface")}
    by = {(r.method, r.path): r for r in m.routes}
    assert "requireAuth" in by[("GET", "/users/:id")].markers and any(x.startswith("global:") for x in by[("GET", "/users/:id")].markers)
    assert any("UseGuards" in x for x in by[("GET", "/orders/:id")].markers) and by[("POST", "/orders")].markers == ()
    assert by[("GET", "/api/items/[id]")].markers == ("locals.user",) and by[("DELETE", "/api/items/[id]")].markers == ()
    assert any(x.callee == "console.log" and "email" in x.names and x.whole_objects == ("user",) for x in m.logs)
    assert {p.name for p in m.packages} == {"express", "zod"}


DART = '''
import 'package:http/http.dart' as http;
class User { final String email; String? name; static const kX = 1; User({required this.email, this.name});
  void f() { print('x ${user.email} $row'); debugPrint(row.toString()); logger.e('err', row); log('plain'); } }
'''


def test_dart_pack_fields_logs_and_packages():
    m = model({"lib/user.dart": DART})
    assert {(d.field, d.type) for d in m.dtos} == {("email", "String"), ("name", "String?")}
    logs = {x.callee: x for x in m.logs}
    assert "email" in logs["print"].names and logs["print"].whole_objects == ("row",)
    assert logs["debugPrint"].whole_objects == ("row",) and logs["logger.e"].whole_objects == ("row",) and logs["log"].names == ()
    assert {p.name for p in m.packages} == {"http"}


def test_manifest_pack_reads_common_ecosystems_and_unknown_code_is_declared():
    m = model({"package.json": json.dumps({"dependencies": {"mixpanel-browser": "1"}, "devDependencies": {"vitest": "1"}}),
               "pubspec.yaml": "dependencies:\n  flutter:\n    sdk: flutter\n  posthog_flutter: ^4\n", "requirements.txt": "sentry-sdk>=1\n# c\n",
               "pyproject.toml": '[project]\ndependencies = ["httpx>=0.2"]\n', "composer.json": json.dumps({"require": {"stripe/stripe-php": "1"}}),
               "go.mod": "module x\nrequire github.com/getsentry/sentry-go v0.1.0\n", "app/build.gradle": "implementation 'com.mixpanel.android:mixpanel-android:7'\n",
               "Podfile": "pod 'Mixpanel'\n", "svc/Main.cs": "class Main {}", "svc/main.rb": "puts 1"})
    names = {(p.ecosystem, p.name) for p in m.packages}
    assert {("npm", "mixpanel-browser"), ("pub", "posthog_flutter"), ("pypi", "sentry-sdk"), ("pypi", "httpx"), ("composer", "stripe/stripe-php"),
            ("go", "github.com/getsentry/sentry-go"), ("maven", "com.mixpanel.android:mixpanel-android"), ("cocoapods", "Mixpanel")} <= names
    assert m.unrecognized == {".cs": 1, ".rb": 1}  # código sin paquete de patrones: se declara, no se ignora


def test_test_paths_are_recognized():
    assert is_test_path("mobile/test/auth_test.dart:5") and is_test_path("src/__tests__/a.ts") and is_test_path("pkg/test_x.py:1")
    assert not is_test_path("src/api/routes.py:1")


# ---------------------------------------------------------------- reglas
def test_m05_code_routes_without_auth_marker_are_candidates_and_markers_pass(tmp_path):
    _, cases = go(tmp_path / "a", "M05", {"api.py": PY, "srv/server.ts": TS})
    msgs = [o for s, o in st(cases, "M05.NO_SECURITY_DECLARED") if s == "review_required"]
    assert any("DELETE /open" in o for o in msgs) and any("POST /orders" in o for o in msgs)
    assert not any("GET /c/{i}" in o for o in msgs) and any(s == "passed" and "indicio, no prueba" in o for s, o in st(cases, "M05.NO_SECURITY_DECLARED"))
    ok = 'from fastapi import APIRouter, Depends\nrouter = APIRouter()\n@router.get("/x")\nasync def f(u=Depends(current_user)): pass\n'
    _, cases = go(tmp_path / "b", "M05", {"api.py": ok})
    assert {s for s, _ in st(cases, "M05.NO_SECURITY_DECLARED")} == {"passed"}


def test_m05_public_routes_and_operator_markers_override_defaults(tmp_path):
    app = {"api.py": 'from fastapi import APIRouter\nrouter = APIRouter()\n@router.get("/health")\nasync def h(): pass\n@router.get("/me")\n@acme_gate\nasync def me(): pass\n'}
    _, cases = go(tmp_path / "a", "M05", app, {"M05": {"public_routes": ["^/health$"]}})
    assert [o for s, o in st(cases, "M05.NO_SECURITY_DECLARED") if s == "review_required"][0].startswith("GET /me")  # @acme_gate no es un marcador genérico
    _, cases = go(tmp_path / "b", "M05", app, {"M05": {"public_routes": ["^/health$"], "auth_markers": ["acme_gate"]}})
    assert {s for s, _ in st(cases, "M05.NO_SECURITY_DECLARED")} == {"passed"}


def test_m02_personal_data_in_log_calls_defective_and_correct(tmp_path):
    bad = {"a.py": 'import logging\nlogger = logging.getLogger("x")\ndef f(row, user):\n    logger.error("fail %s", row)\n    logger.info(f"u {user.email}")\n',
           "b.js": 'function g(user){ console.log("u", user.email); }', "c.dart": "void h(){ print('v ${user.phone}'); }"}
    res, cases = go(tmp_path / "a", "M02", bad)
    obs = [o for s, o in st(cases, "M02.PERSONAL_DATA_IN_LOG_CALL") if s == "review_required"]
    assert len(obs) == 4 and any("objeto completo: row" in o for o in obs) and any("PII por nombre: email" in o for o in obs) and any("phone" in o for o in obs)
    assert "mi_secreto" not in json.dumps([c.model_dump(mode="json") for c in cases])
    ok = {"a.py": 'import logging\nlogger = logging.getLogger("x")\ndef f(item_id, count):\n    logger.info("created id=%s count=%s", item_id, count)\n'}
    _, cases = go(tmp_path / "b", "M02", ok)
    assert {s for s, _ in st(cases, "M02.PERSONAL_DATA_IN_LOG_CALL")} == {"passed"}
    _, cases = go(tmp_path / "c", "M02", {"test/t.py": bad["a.py"]})  # los archivos de prueba no cuentan
    assert not st(cases, "M02.PERSONAL_DATA_IN_LOG_CALL")


def test_m01_code_model_fields_with_pii_names_need_inventory(tmp_path):
    app = {"api/models.py": "from pydantic import BaseModel\nclass Signup(BaseModel):\n    email: str\n    plan: str\n", "test/fix.py": "from pydantic import BaseModel\nclass T(BaseModel):\n    phone: str\n"}
    _, cases = go(tmp_path / "a", "M01", app, {"M01": {"inventory": [], "destinations": []}})
    got = [o for s, o in st(cases, "M01.PII_UNCATALOGED") if s == "review_required"]
    assert len(got) == 1 and "email" in got[0] and "Signup" in got[0] and "phone" not in got[0]
    inv = [{"component": "db", "operation": "users", "direction": "store", "field_path": "email", "type": "text", "classification": "personal", "purpose": "P1", "owner": "o"}]
    _, cases = go(tmp_path / "b", "M01", app, {"M01": {"inventory": inv, "destinations": [],
        "model_bindings": {"api/models.py#Signup": {"component":"db","operation":"users","direction":"store"}}}})
    assert {s for s, _ in st(cases, "M01.PII_UNCATALOGED")} == {"passed"}


def test_m10_and_m01_use_operator_sdk_table_for_package_destinations(tmp_path):
    app = {"package.json": json.dumps({"dependencies": {"mixpanel-browser": "1", "left-pad": "1"}})}
    table = {"mixpanel-browser": "*.mixpanel.com"}
    _, cases = go(tmp_path / "a", "M10", app, {"M10": {"approved": [{"destination_key": "api.other.com", "fields": [], "region": None, "region_source": "unknown"}], "sdk_table": table}})
    assert any(s == "review_required" and "*.mixpanel.com" in o and "mixpanel-browser" in o for s, o in st(cases, "M10.UNREGISTERED_DESTINATION"))
    _, cases = go(tmp_path / "b", "M10", app, {"M10": {"approved": [{"destination_key": "*.mixpanel.com", "fields": [], "region": None, "region_source": "unknown"}], "sdk_table": table}})
    assert not [1 for s, _ in st(cases, "M10.UNREGISTERED_DESTINATION") if s != "passed"]
    _, cases = go(tmp_path / "c", "M01", app, {"M01": {"inventory": [], "destinations": []}, "M10": {"sdk_table": table}})
    assert any(s == "review_required" and "mixpanel" in o for s, o in st(cases, "M01.UNREGISTERED_DESTINATION"))
    _, cases = go(tmp_path / "d", "M01", app, {"M01": {"inventory": [], "destinations": [{"destination_key": "*.mixpanel.com", "purpose": "P", "owner": "o"}]}, "M10": {"sdk_table": table}})
    assert not [1 for s, o in st(cases, "M01.UNREGISTERED_DESTINATION") if s == "review_required" and "mixpanel" in o]


def test_m07_right_routes_found_missing_and_unrecognized_code(tmp_path):
    app = {"api.py": 'from fastapi import APIRouter\nrouter = APIRouter()\n@router.get("/me/export")\nasync def e(): pass\n'}
    ref = {"M07": {"right_routes": [{"right": "access", "method": "GET", "path_regex": "export"}, {"right": "erasure", "method": "DELETE", "path_regex": "/me"}]}}
    _, cases = go(tmp_path / "a", "M07", app, ref)
    got = dict(((c.case_id.split("-")[-1]), c.status.value) for c in cases if c.rule_id == "M07.RIGHT_CAPABILITY_NOT_FOUND")
    assert got == {"access": "passed", "erasure": "review_required"}
    _, cases = go(tmp_path / "b", "M07", {"Main.java": "class Main {}"}, ref)
    (c,) = [c for c in cases if c.rule_id == "M07.RIGHT_CAPABILITY_NOT_FOUND"]
    assert c.status.value == "inconclusive" and c.reason_code.value == "CAPABILITY_NOT_IMPLEMENTED"


def test_sdk_table_entry_with_several_destinations_and_docs_are_not_destinations(tmp_path):
    app = {"pubspec.yaml": "dependencies:\n  google_fonts: ^6\n", "docs/mercado.md": "ver https://competidor.example.net/x", "mock/a.html": '<script src="https://cdn.example.net/a.js">'}
    table = {"google_fonts": ["fonts.googleapis.com", "fonts.gstatic.com"]}
    _, cases = go(tmp_path / "a", "M10", app, {"M10": {"approved": [{"destination_key": "api.example.org", "fields": [], "region": None, "region_source": "unknown"}], "sdk_table": table}})
    got = [o for s, o in st(cases, "M10.UNREGISTERED_DESTINATION") if s == "review_required"]
    assert len(got) == 2 and all("google_fonts" in o for o in got) and not any("competidor" in o or "cdn.example" in o for _, o in st(cases, "M10.UNREGISTERED_DESTINATION"))


def test_router_prefix_is_part_of_the_route_and_widget_state_is_not_a_model():
    m = model({"a.py": 'from fastapi import APIRouter\nrouter = APIRouter(prefix="/consents")\n@router.get("/current")\nasync def c(): pass\n@router.get("")\nasync def root(): pass\n',
               "ui.dart": "class _S extends State<W> { final _emailController = 1; String? email; }\nclass Profile { final String _secret; final String email; }"})
    assert {(r.method, r.path) for r in m.routes} == {("GET", "/consents/current"), ("GET", "/consents")}
    assert {(d.model, d.field) for d in m.dtos} == {("Profile", "email")}  # sin el estado del widget ni campos privados


def test_m01_code_fields_match_inventory_across_naming_styles(tmp_path):
    app = {"lib/m.dart": "class Contact { final String phoneNumber; }", "api/m.py": "from pydantic import BaseModel\nclass C(BaseModel):\n    phone_number: str\n"}
    inv = [{"component": "db", "operation": "c", "direction": "store", "field_path": "phone-number", "type": "text", "classification": "personal", "purpose": "P", "owner": "o"}]
    ref = {"PII": dict(PII, field_keywords=[{"keyword": "phone", "pii_type": "PHONE", "confidence": "media"}])}
    links = {name: {"component":"db", "operation":"c", "direction":"store",
                    "fields":{"phone_number":"phone-number","phoneNumber":"phone-number"}}
             for name in ("lib/m.dart#Contact","api/m.py#C")}
    _, cases = go(tmp_path, "M01", app, dict(ref, M01={"inventory": inv, "destinations": [], "model_bindings":links}))
    assert {s for s, _ in st(cases, "M01.PII_UNCATALOGED")} == {"passed"}


PHP = '''<?php
use Illuminate\\Support\\Facades\\Route;
class Patient extends Model {
    protected $fillable = ['email', 'name'];
    protected $hidden = ['password'];
    public string $email;
    private ?int $age = 0;
    public static $registry = [];
    public function __construct(public string $phone) { $this->middleware('auth'); }
}
Route::middleware('auth')->get('/patients/{id}', [PatientController::class, 'show']);
Route::get('/open', 'C@o');
Route::prefix('api')->middleware(['auth', 'verified'])->group(function () {
    Route::get('/v1', [A::class, 'x']);
    Route::post('/v2', 'x');
});
Route::group(['middleware' => 'jwt', 'prefix' => 'adm'], function () { Route::delete('/u/{id}', 'x'); });
Route::match(['get', 'post'], '/m', 'x');
Log::info('x', ['email' => $p->email, 'obj' => $patient]);
error_log($patient->email);
'''

GO = '''package main
import ("log"; "net/http"; "github.com/gin-gonic/gin")
type Patient struct { Email string `json:"email"`; Age int; Name, Phone string }
func main() {
	r := gin.Default()
	r.Use(logger)
	api := r.Group("/api", authRequired())
	api.GET("/p/:id", mw, show)
	r.GET("/open", openHandler)
	http.HandleFunc("/h", authMiddleware(h))
	http.HandleFunc("GET /v22", h)
	log.Printf("read %s", p.Email)
	slog.Info("email", "email", patient)
	fmt.Println(patient)
}'''


def test_php_pack_laravel_routes_chained_middleware_groups_models_and_logs():
    m = model({"routes/web.php": PHP})
    routes = {(r.method, r.path): r.markers for r in m.routes}
    assert routes[("GET", "/patients/{id}")] == ("auth",) and routes[("GET", "/open")] == ()
    assert routes[("GET", "/api/v1")] == ("auth", "verified") and routes[("POST", "/api/v2")] == ("auth", "verified")  # prefijo y middleware heredados del grupo
    assert routes[("DELETE", "/adm/u/{id}")] == ("jwt",) and ("GET/POST", "/m") in routes
    fields = {(d.model, d.field, d.framework) for d in m.dtos}
    assert ("Patient", "email", "laravel-fillable") in fields and ("Patient", "email", "php-class") in fields and ("Patient", "phone", "php-class") in fields
    assert not {f for _, f, _ in fields} & {"password", "registry"}  # $hidden es configuración de Eloquent y lo estático no es un campo
    assert [g.marker for g in m.guards] == ["auth"]
    logs = {l.callee: l for l in m.logs}
    assert "email" in logs["Log::info"].names and logs["Log::info"].whole_objects == ("patient",) and "email" in logs["error_log"].names
    assert model({"broken.php": "<?php class { ;;"}).unparsed in ([], ["broken.php"])  # un archivo roto no tumba el análisis


def test_go_pack_gin_net_http_groups_structs_logs_and_modules():
    m = model({"main.go": GO})
    routes = {(r.method, r.path): r.markers for r in m.routes}
    assert routes[("GET", "/api/p/:id")] == ("logger", "authRequired", "mw")  # Use global + middleware del grupo + middleware de la ruta
    assert routes[("GET", "/open")] == ("logger",) and routes[("ANY", "/h")] == ("authMiddleware",) and ("GET", "/v22") in routes
    assert [g.marker for g in m.guards] == ["logger"]
    fields = {(d.model, d.field) for d in m.dtos}
    assert fields == {("Patient", "email"), ("Patient", "Age"), ("Patient", "Name"), ("Patient", "Phone")}  # la etiqueta json manda cuando existe
    logs = {l.callee: l for l in m.logs}
    assert "Email" in logs["log.Printf"].names and "read %s" not in logs["log.Printf"].names  # el formato no es un nombre
    assert "email" in logs["slog.Info"].names and logs["slog.Info"].whole_objects == ("patient",) and logs["fmt.Println"].whole_objects == ("patient",)
    assert [(p.ecosystem, p.name) for p in m.packages] == [("go", "github.com/gin-gonic/gin")]  # la biblioteca estándar no cuenta


def test_php_and_go_are_no_longer_declared_unanalyzed_but_other_languages_still_are():
    m = model({"a.php": "<?php echo 1;", "b.go": "package main", "C.cs": "class C {}", "d.rb": "puts 1"})
    assert m.files == {"php": 1, "go": 1} and m.unrecognized == {".cs": 1, ".rb": 1}
    from verificador_mcp.readers.code.observations import is_test_path

    assert is_test_path("pkg/user_test.go") and is_test_path("app/UserTest.php") and not is_test_path("pkg/user.go")


def test_m05_and_m02_use_php_and_go_code(tmp_path):
    php = {"routes/web.php": "<?php\nRoute::get('/a', 'x');\nRoute::middleware('auth')->get('/b', 'y');\n", "c.php": "<?php\nLog::info('r', ['email' => $p->email]);\n"}
    _, cases = go(tmp_path / "a", "M05", php)
    assert [c for c in st(cases, "M05.NO_SECURITY_DECLARED") if c[0] == "review_required"] and "GET /a" in st(cases, "M05.NO_SECURITY_DECLARED")[0][1]
    _, logs = go(tmp_path / "b", "M02", php)
    assert any(s == "review_required" and "email" in o for s, o in st(logs, "M02.PERSONAL_DATA_IN_LOG_CALL"))
    gofiles = {"main.go": 'package main\nfunc main() {\n\tr.GET("/a", show)\n\tr.GET("/b", authRequired(), show)\n}\n'}
    _, gcases = go(tmp_path / "c", "M05", gofiles)
    obs = [o for s, o in st(gcases, "M05.NO_SECURITY_DECLARED") if s == "review_required"]
    assert len(obs) == 1 and "GET /a" in obs[0]


JAVA = '''package a;
import org.slf4j.Logger;
@RestController
@RequestMapping("/api")
@PreAuthorize("isAuthenticated()")
public class PatientController {
  private static final Logger log = null;
  @GetMapping("/patients/{id}")
  public Patient show(@PathVariable long id) { log.info("read {}", patient.getEmail()); System.out.println(p); return null; }
  @RequestMapping(value = "/old", method = RequestMethod.POST)
  public void old() {}
  @PostMapping("/open") @PermitAll
  public void open() {}
}
@Path("/jax")
public class R { @GET @Path("/x") public String x() { return ""; } }
@Entity
public class Patient { @Id private Long id; private String email; private static int COUNT; private Logger log; }
public record PatientDto(String email, int age) {}
class Sec { void c(HttpSecurity http) { http.authorizeHttpRequests(a -> a.anyRequest().authenticated()); } }
'''

KOTLIN = '''package a
import org.slf4j.LoggerFactory
data class Patient(val email: String, var age: Int?)
@RestController
@RequestMapping("/api")
@PreAuthorize("isAuthenticated()")
class PatientController {
  private val log = LoggerFactory.getLogger(javaClass)
  @GetMapping("/patients/{id}")
  fun show(@PathVariable id: Long): Patient { log.info("read {} ${patient.email}", patient.email); println(p); return p }
  @PostMapping("/open") @PermitAll
  fun open() {}
}
fun Application.module() {
  routing {
    authenticate("jwt") { get("/secure/{id}") { call.respond(1) } }
    get("/open") { call.respond(2) }
    route("/api") { post("/x") { } ; authenticate { delete("/y") { } } }
  }
}
'''


def test_java_pack_spring_jaxrs_security_markers_entities_records_and_logs():
    m = model({"src/PatientController.java": JAVA})
    routes = {(r.method, r.path): r.markers for r in m.routes}
    assert routes[("GET", "/api/patients/{id}")] == ("PreAuthorize",) and routes[("POST", "/api/old")] == ("PreAuthorize",)
    assert routes[("POST", "/api/open")] == ("PermitAll",)  # @PermitAll en el método anula la seguridad de la clase
    assert routes[("GET", "/jax/x")] == ()  # JAX-RS: @Path de clase + de método
    assert {(d.model, d.field, d.framework) for d in m.dtos} == {("Patient", "id", "java-entity"), ("Patient", "email", "java-entity"),
                                                                  ("PatientDto", "email", "java-record"), ("PatientDto", "age", "java-record")}  # sin campos estáticos ni el Logger
    logs = {l.callee: l for l in m.logs}
    assert "email" in logs["log.info"].names and logs["System.out.println"].whole_objects == ("p",)  # getEmail() → email
    assert [g.marker for g in m.guards] == ["anyRequest().authenticated()"]


def test_kotlin_pack_spring_ktor_data_classes_and_logs():
    m = model({"src/App.kt": KOTLIN})
    routes = {(r.method, r.path): (r.framework, r.markers) for r in m.routes}
    assert routes[("GET", "/api/patients/{id}")] == ("kotlin-spring", ("PreAuthorize",)) and routes[("POST", "/api/open")] == ("kotlin-spring", ("PermitAll",))
    assert routes[("GET", "/secure/{id}")] == ("ktor", ("authenticate",)) and routes[("GET", "/open")] == ("ktor", ())
    assert routes[("POST", "/api/x")] == ("ktor", ()) and routes[("DELETE", "/api/y")] == ("ktor", ("authenticate",))  # route() agrega prefijo, authenticate() agrega marcador
    assert {(d.model, d.field, d.type) for d in m.dtos} == {("Patient", "email", "String"), ("Patient", "age", "Int?")}
    logs = {l.callee: l for l in m.logs}
    assert "email" in logs["log.info"].names and logs["println"].whole_objects == ("p",)


def test_java_and_kotlin_are_analyzed_and_remaining_languages_still_declared():
    m = model({"A.java": "class A {}", "b.kt": "class B", "c.cs": "class C {}", "d.rb": "puts 1", "e.swift": "let x = 1"})
    assert m.files == {"java": 1, "kotlin": 1} and m.unrecognized == {".cs": 1, ".rb": 1, ".swift": 1}
    from verificador_mcp.readers.code.observations import is_test_path

    assert is_test_path("src/test/java/UserTest.java") and is_test_path("app/UserTests.kt") and not is_test_path("src/main/java/User.java")


def test_m05_and_m02_use_java_and_kotlin_code(tmp_path):
    java = {"C.java": '@RestController\nclass C {\n @GetMapping("/a") void a() {}\n @PreAuthorize("x") @GetMapping("/b") void b() { log.info("r", p.getEmail()); }\n}\n'}
    _, cases = go(tmp_path / "a", "M05", java)
    open_ = [o for s, o in st(cases, "M05.NO_SECURITY_DECLARED") if s == "review_required"]
    assert len(open_) == 1 and "GET /a" in open_[0]
    _, logs = go(tmp_path / "b", "M02", java)
    assert any(s == "review_required" and "email" in o for s, o in st(logs, "M02.PERSONAL_DATA_IN_LOG_CALL"))
    kt = {"App.kt": 'fun Application.m() { routing { get("/a") { } ; authenticate("j") { get("/b") { } } } }\n'}
    _, kcases = go(tmp_path / "c", "M05", kt)
    kopen = [o for s, o in st(kcases, "M05.NO_SECURITY_DECLARED") if s == "review_required"]
    assert len(kopen) == 1 and "GET /a" in kopen[0]
