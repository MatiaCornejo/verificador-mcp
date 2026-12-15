"""Escenarios de validación de M11 (TLS, cifrado, secretos y rotación, SPEC §20)."""
import functools
import ssl

from probe_live import app, crypto_cases
from framework import Requirement, Scenario, ev_cases
from tls_live import tls_server

CHECK = "M11"
TITLE = "M11: TLS, cifrado, secretos y rotación"
SPEC_SECTION = "§20"
TOOL = "validate_crypto_secrets"

BASE = {"min_version": "TLSv1.2"}
TLS_OK = {"case_id": "t", "kind": "tls_report", "observations": {"certificate_valid": True, "version": "TLSv1.3"}}
DECRYPT = {"case_id": "d", "kind": "decrypt_permission", "observations": {"unauthorized_decrypt_denied": True}}
ROTATION = {"case_id": "k", "kind": "key_rotation", "observations": {"old_data_readable": True, "new_data_readable": True}}
TAMPER = {"case_id": "m", "kind": "tamper", "observations": {"authenticated_encryption": True, "profile_authorizes_tamper": True, "tampered_rejected": True}}
GOOD = [TLS_OK, DECRYPT, ROTATION, TAMPER]

AWS = "AKIAZ5Y7Q3W9E2R4T6U8"
JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijklmnop12345"
PWD = "Sup3rS3cretValue99"


def obs(case, **o):
    return {**case, "observations": {**case["observations"], **o}}


def ev(cases, **kw):
    return {"crypto-cases.json": ev_cases("M11", cases, **kw)}


def mk(code=None, cases=GOOD, baseline=BASE, **kw):
    return dict(code=code or {"README.md": "sin secretos\n"}, evidence=ev(cases), reference={"tls_baseline": baseline}, **kw)


def live(**kw):
    return functools.partial(tls_server, **kw)


REQUIREMENTS = [
    Requirement("R1", "§20 ¶2", "Sonda TLS no destructiva: validar certificado, nombre y versión negociada contra destinos configurados; nunca `verify=False`.", ("M11.CERTIFICATE_INVALID", "M11.TLS_BASELINE_FAILED")),
    Requirement("R2", "§20 ¶2", "Comparar la versión negociada con la baseline.", ("M11.TLS_BASELINE_FAILED",)),
    Requirement("R3", "§20 ¶2", "Buscar secretos con detectores declarados y contexto, redactar antes de devolver; un candidato ambiguo requiere revisión.", ("M11.EMBEDDED_SECRET",)),
    Requirement("R4", "§20 ¶3", "En ensayo aislado, observar la rotación de una clave de prueba y el rechazo al usuario sin permiso.", ("M11.KEY_ROTATION_FAILED", "M11.DECRYPTION_PERMISSION_EXCESSIVE")),
    Requirement("R5", "§20 ¶3", "Alterar ciphertext solo con perfil autorizado y esquema con integridad autenticada; un ciphertext alterado se rechaza.", ("M11.CIPHERTEXT_TAMPER_ACCEPTED",)),
    Requirement("R6", "§20 ¶4", "La ausencia de acceso no se transforma en resultado favorable.", ()),
    Requirement("R7", "§29 F04/F10 (fuera de §20)", "Cliente sin tráfico en claro, credenciales revocadas, entornos separados y cifrado en reposo declarado.",
                ("M11.CLEARTEXT_OR_INSECURE_CLIENT", "M11.REVOKED_CREDENTIAL_VALID", "M11.ENVIRONMENT_CREDENTIALS_SHARED", "M11.AT_REST_ENCRYPTION_NOT_EVIDENCED")),
    Requirement("R8", "§6 y §20", "Sin evidencia, de otra revisión o con plantillas sin completar no hay `pass`.", ()),
]

EVIDENCE = [
    ("`reference.M11.endpoints` (`host`, `port`) autorizados por el operador", "Operador", "R1, R2", "Sin endpoints en `isolated_test` se declara que la sonda TLS no se ejecutó", "M11-V27"),
    ("`reference.M11.tls_baseline.min_version` (y `ca_bundle`)", "Operador", "R2", "Sin baseline: `TLS_BASELINE_FAILED` `inconclusive`", "M11-V15"),
    ("Repositorio (detectores de secretos)", "Repositorio examinado", "R3", "Repositorio vacío: `inconclusive`", "M11-V09"),
    ("`crypto-cases.json` (`evidence-cases/1`; kinds `tls_report`, `key_rotation`, `decrypt_permission`, `tamper`, `credential_revocation`, `env_separation`, `data_store`)", "Operador (ejecuta y reporta)", "R1, R4–R7", "Ausente: reglas base `not_executed`", "M11-V29"),
    ("Manifiestos nativos (Android/iOS)", "Repositorio examinado", "R7", "Solo cleartext/ATS/debuggable/flags; sin conector de dispositivo", "M11-V24"),
]

NOTES = [
    "`AT_REST_ENCRYPTION_NOT_EVIDENCED` es una regla de extensión (art. 14 quinquies a) y espera aprobación de Legal.",
    "Es el único módulo con una sonda real (`tls-handshake`): los escenarios M11-V30 a V36 levantan un servidor TLS local sintético con certificados generados al vuelo (`openssl`); no usan red externa.",
    "`crypto-probe` está registrada (2026-10-26): con `probe_cases` y un objetivo de ensayo autorizado el verificador ejecuta rotación, descifrado, alteración y revocación (M11-V39 a V41); sin ellos solo hay evidencia aportada.",
    "Los detectores de secretos son fijos en el código (clave privada, AWS, JWT y `clave = \"valor\"`); no hay un registro de detectores configurable por el operador, como sugiere el SPEC ('detectores declarados').",
]

SCENARIOS = [
    Scenario("M11-V01", "Reporte TLS válido, secretos ausentes y pruebas de cifrado correctas", "correcto", "R1",
             "pass con las pruebas dinámicas etiquetadas como aportadas.",
             **mk(),
             expect_result="pass", expect_cases=(("M11.CERTIFICATE_INVALID", "passed"), ("M11.EMBEDDED_SECRET", "passed"), ("M11.KEY_ROTATION_FAILED", "passed"))),
    # ---------------- R3: secretos ----------------
    Scenario("M11-V02", "Clave de AWS embebida en el código", "defectuoso", "R3",
             "fail en M11.EMBEDDED_SECRET con localizador, valor redactado.",
             **mk(code={"src/cfg.py": f"AWS = '{AWS}'\n"}),
             expect_result="fail", expect_cases=(("M11.EMBEDDED_SECRET", "failed"),), forbid_in_report=(AWS,), showcase=True,
             expect_controls=(("C12", "fail"),)),
    Scenario("M11-V03", "Clave privada PEM y JWT embebidos", "defectuoso", "R3",
             "fail para ambos tipos, sin reproducir los valores.",
             **mk(code={"src/key.pem": "-----BEGIN RSA PRIVATE KEY-----\nMIIEow\n", "src/t.py": f"T = '{JWT}'\n"}),
             expect_result="fail", expect_cases=(("M11.EMBEDDED_SECRET", "failed"),), forbid_in_report=(JWT, "MIIEow")),
    Scenario("M11-V04", "Contraseña entre comillas en el código", "defectuoso", "R3",
             "review_required: un candidato ambiguo requiere revisión; valor redactado.",
             **mk(code={"src/db.py": f"password = '{PWD}'\n"}),
             expect_result="review_required", expect_cases=(("M11.EMBEDDED_SECRET", "review_required"),), forbid_in_report=(PWD,)),
    Scenario("M11-V05", "Contraseña sin comillas en un archivo `.env`", "defectuoso", "R3",
             "Un secreto en `.env` (sin comillas) se detecta como candidato (review_required), valor redactado.",
             **mk(code={".env": f"DB_PASSWORD={PWD}\n"}),
             expect_result="review_required", expect_cases=(("M11.EMBEDDED_SECRET", "review_required"),), forbid_in_report=(PWD,)),
    Scenario("M11-V06", "Tokens de otros proveedores (GitHub, Slack, Stripe)", "defectuoso", "R3",
             "Detectores declarados: los formatos comunes de tokens se detectan, valores redactados.",
             **mk(code={"src/tok.py": "GH = 'ghp_a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8'\nSLACK = 'xoxb-123456789012-abcdefghijkl'\nSTRIPE = 'sk_live_51HqXyZaBcDeFgHiJkLmNoPq'\n"}),
             expect_result="fail", expect_cases=(("M11.EMBEDDED_SECRET", "failed"),), forbid_in_report=("ghp_a1B2c3D4", "xoxb-1234567", "sk_live_51HqXyZ")),
    Scenario("M11-V07", "Clave de AWS en una línea que contiene la palabra 'example'", "defectuoso", "R3",
             "Un placeholder en un comentario cercano no oculta una clave real: sigue siendo un secreto.",
             **mk(code={"src/cfg.py": f"AWS = '{AWS}'  # example de uso en el manual\n"}),
             expect_result="fail", expect_cases=(("M11.EMBEDDED_SECRET", "failed"),), forbid_in_report=(AWS,)),
    Scenario("M11-V08", "Valor de contraseña que es una referencia a variable de entorno o placeholder", "correcto", "R3",
             "No se reporta: no contiene el secreto.",
             **mk(code={"src/cfg.py": "password = 'env(DB_PASSWORD)'\ntoken = '${API_TOKEN}'\n"}),
             expect_result="pass", expect_cases=(("M11.EMBEDDED_SECRET", "passed"),)),
    Scenario("M11-V09", "Repositorio sin archivos examinables", "ausente", "R6",
             "Cero archivos nunca aprueba.",
             code={}, evidence=ev(GOOD), reference={"tls_baseline": BASE},
             expect_result="inconclusive", expect_cases=(("M11.EMBEDDED_SECRET", "inconclusive"),), expect_no=(("M11.EMBEDDED_SECRET", "passed"),)),
    Scenario("M11-V10", "Secreto en un archivo de pruebas", "límite", "R3",
             "Los fixtures de prueba también se examinan: el hallazgo es un candidato a revisión.",
             **mk(code={"tests/test_db.py": f"password = '{PWD}'\n"}),
             expect_result="review_required", expect_cases=(("M11.EMBEDDED_SECRET", "review_required"),)),
    # ---------------- R1/R2: TLS aportado ----------------
    Scenario("M11-V11", "Reporte TLS con certificado rechazado", "defectuoso", "R1",
             "fail en M11.CERTIFICATE_INVALID.",
             **mk(cases=[obs(TLS_OK, certificate_valid=False, error="hostname mismatch")] + GOOD[1:]),
             expect_result="fail", expect_cases=(("M11.CERTIFICATE_INVALID", "failed"),)),
    Scenario("M11-V12", "Reporte TLS con versión por debajo de la baseline", "defectuoso", "R2",
             "fail en M11.TLS_BASELINE_FAILED.",
             **mk(cases=[obs(TLS_OK, version="TLSv1.1")] + GOOD[1:]),
             expect_result="fail", expect_cases=(("M11.TLS_BASELINE_FAILED", "failed"),)),
    Scenario("M11-V13", "Reporte TLS sin el campo `certificate_valid`", "ausente", "R1",
             "Sin observar la validez del certificado no puede aprobarse: inconclusive.",
             **mk(cases=[{"case_id": "t", "kind": "tls_report", "observations": {"version": "TLSv1.3"}}] + GOOD[1:]),
             expect_result="inconclusive", expect_cases=(("M11.CERTIFICATE_INVALID", "inconclusive"),)),
    Scenario("M11-V14", "Reporte TLS sin handshake (error de conexión)", "ausente", "R6",
             "inconclusive: la ausencia de acceso no es un resultado favorable.",
             **mk(cases=[{"case_id": "t", "kind": "tls_report", "observations": {"error_kind": "connect", "error": "timeout"}}] + GOOD[1:]),
             expect_result="inconclusive", expect_cases=(("M11.CERTIFICATE_INVALID", "inconclusive"),)),
    Scenario("M11-V15", "Reporte TLS sin `min_version` en la referencia", "ausente", "R2",
             "inconclusive: la baseline la aporta el operador.",
             **mk(baseline={}),
             expect_result="inconclusive", expect_cases=(("M11.TLS_BASELINE_FAILED", "inconclusive"),)),
    # ---------------- R4/R5: cifrado aportado ----------------
    Scenario("M11-V16", "Una identidad sin permiso pudo descifrar", "defectuoso", "R4",
             "fail en M11.DECRYPTION_PERMISSION_EXCESSIVE.",
             **mk(cases=[TLS_OK, obs(DECRYPT, unauthorized_decrypt_denied=False), ROTATION, TAMPER]),
             expect_result="fail", expect_cases=(("M11.DECRYPTION_PERMISSION_EXCESSIVE", "failed"),)),
    Scenario("M11-V17", "Tras la rotación se pierde el acceso a datos anteriores", "defectuoso", "R4",
             "fail en M11.KEY_ROTATION_FAILED.",
             **mk(cases=[TLS_OK, DECRYPT, obs(ROTATION, old_data_readable=False), TAMPER]),
             expect_result="fail", expect_cases=(("M11.KEY_ROTATION_FAILED", "failed"),)),
    Scenario("M11-V18", "Se acepta un ciphertext alterado", "defectuoso", "R5",
             "fail en M11.CIPHERTEXT_TAMPER_ACCEPTED.",
             **mk(cases=[TLS_OK, DECRYPT, ROTATION, obs(TAMPER, tampered_rejected=False)]),
             expect_result="fail", expect_cases=(("M11.CIPHERTEXT_TAMPER_ACCEPTED", "failed"),)),
    Scenario("M11-V19", "Caso de alteración de ciphertext sin la observación `tampered_rejected`", "límite", "R5",
             "Sin observar el rechazo no se aprueba.",
             **mk(cases=[TLS_OK, DECRYPT, ROTATION, {"case_id": "m", "kind": "tamper", "observations": {"authenticated_encryption": True, "profile_authorizes_tamper": True}}]),
             expect_result="fail", expect_cases=(("M11.CIPHERTEXT_TAMPER_ACCEPTED", "failed"),)),
    Scenario("M11-V20", "Prueba de alteración con un esquema sin integridad autenticada", "límite", "R5",
             "La alteración solo se prueba con esquema de integridad autenticada: si no la tiene, la regla no aplica y el esquema se revisa.",
             **mk(cases=[TLS_OK, DECRYPT, ROTATION, obs(TAMPER, authenticated_encryption=False, scheme="AES-CBC sin MAC")]),
             expect_result="review_required", expect_cases=(("M11.CIPHERTEXT_TAMPER_ACCEPTED", "review_required"),)),
    Scenario("M11-V37", "Prueba de alteración sin declarar esquema autenticado ni perfil autorizante", "ausente", "R5",
             "Sin esos datos la prueba no puede darse por válida: inconclusive.",
             **mk(cases=[TLS_OK, DECRYPT, ROTATION, {"case_id": "m", "kind": "tamper", "observations": {"tampered_rejected": True}}]),
             expect_result="inconclusive", expect_cases=(("M11.CIPHERTEXT_TAMPER_ACCEPTED", "inconclusive"),)),
    Scenario("M11-V38", "El perfil no autoriza alterar ciphertext", "límite", "R5",
             "Solo se altera ciphertext cuando el perfil lo autoriza: la prueba no aplica.",
             **mk(cases=[TLS_OK, DECRYPT, ROTATION, obs(TAMPER, profile_authorizes_tamper=False)]),
             expect_result="inconclusive", expect_cases=(("M11.CIPHERTEXT_TAMPER_ACCEPTED", "inconclusive"),)),
    # ---------------- R7 ----------------
    Scenario("M11-V21", "Credencial revocada que sigue siendo válida", "defectuoso", "R7",
             "fail en M11.REVOKED_CREDENTIAL_VALID.",
             **mk(cases=GOOD + [{"case_id": "r", "kind": "credential_revocation", "observations": {"revoked_still_valid": True}}]),
             expect_result="fail", expect_cases=(("M11.REVOKED_CREDENTIAL_VALID", "failed"),)),
    Scenario("M11-V22", "Producción y pruebas comparten credencial", "defectuoso", "R7",
             "fail en M11.ENVIRONMENT_CREDENTIALS_SHARED.",
             **mk(cases=GOOD + [{"case_id": "e", "kind": "env_separation", "observations": {"environments": [{"name": "prod", "credential_ref": "k1"}, {"name": "test", "credential_ref": "k1"}]}}]),
             expect_result="fail", expect_cases=(("M11.ENVIRONMENT_CREDENTIALS_SHARED", "failed"),)),
    Scenario("M11-V23", "Almacén con datos clasificados sin protección en reposo", "defectuoso", "R7",
             "fail con `at_rest_protection: none`; review_required si se declara sin evidencia.",
             **mk(cases=GOOD + [{"case_id": "s1", "kind": "data_store", "observations": {"store_id": "db", "holds_classified_data": True, "at_rest_protection": "none"}},
                               {"case_id": "s2", "kind": "data_store", "observations": {"store_id": "bucket", "holds_classified_data": True, "at_rest_protection": "encryption"}}]),
             expect_result="fail", expect_cases=(("M11.AT_REST_ENCRYPTION_NOT_EVIDENCED", "failed"), ("M11.AT_REST_ENCRYPTION_NOT_EVIDENCED", "review_required"))),
    Scenario("M11-V24", "Android con tráfico en claro y app depurable", "defectuoso", "R7",
             "fail en M11.CLEARTEXT_OR_INSECURE_CLIENT, con el límite de que no hay conector de dispositivo.",
             **mk(code={"android/AndroidManifest.xml": '<manifest xmlns:android="http://schemas.android.com/apk/res/android"><application android:usesCleartextTraffic="true" android:debuggable="true"/></manifest>'}),
             expect_result="fail", expect_cases=(("M11.CLEARTEXT_OR_INSECURE_CLIENT", "failed"),), expect_limits=("no hay conector de dispositivo",)),
    # ---------------- R8: ausencias ----------------
    Scenario("M11-V25", "Evidencia de otra revisión", "ausente", "R8",
             "inconclusive: no se hereda.",
             code={"README.md": "x\n"}, evidence=ev(GOOD, revision="otra"), reference={"tls_baseline": BASE},
             expect_result="inconclusive", expect_cases=(("M11.KEY_ROTATION_FAILED", "inconclusive"),)),
    Scenario("M11-V26", "Plantillas sin completar", "ausente", "R8",
             "Las plantillas se descartan; nunca `pass`.",
             **mk(cases=[{**c, "template": True} for c in GOOD]),
             expect_result="inconclusive", expect_no=(("M11.KEY_ROTATION_FAILED", "passed"),)),
    Scenario("M11-V27", "Modo isolated_test sin endpoints ni casos de sonda de cifrado", "límite", "R4",
             "Sin endpoints se declara que la sonda TLS no se ejecutó; sin casos declarados la sonda de cifrado no ejecuta nada y se declara.",
             active_tests=True, **mk(),
             expect_result="inconclusive", expect_cases=(("M11.KEY_ROTATION_FAILED", "not_executed"), ("M11.KEY_ROTATION_FAILED", "passed")),
             expect_limits=("Sin endpoints configurados",)),
    Scenario("M11-V28", "Caso con `kind` desconocido", "límite", "R8",
             "Se ignora y se declara.",
             **mk(cases=GOOD + [{"case_id": "z", "kind": "inventado", "observations": {}}]),
             expect_result="pass", expect_limits=("kind desconocido",)),
    Scenario("M11-V29", "Sin `crypto-cases.json` ni endpoints", "ausente", "R8",
             "Cero casos dinámicos nunca aprueba.",
             code={"README.md": "x\n"}, reference={"tls_baseline": BASE},
             expect_result="inconclusive", expect_cases=(("M11.TLS_BASELINE_FAILED", "not_executed"),), expect_no=(("M11.TLS_BASELINE_FAILED", "passed"),)),
    # ---------------- sonda TLS real (servidor local sintético) ----------------
    Scenario("M11-V30", "Sonda real: certificado de una CA confiable y TLS ≥ 1.2", "correcto", "R1",
             "pass con origen `executed_by_verifier`: certificado, nombre y versión validados por el verificador.",
             active_tests=True, code={"README.md": "x\n"}, evidence=ev([DECRYPT, ROTATION, TAMPER]), reference={}, live=live(), requires=("openssl",),
             live_note="Servidor TLS local en 127.0.0.1 con certificado firmado por una CA de prueba incluida como `ca_bundle`; baseline `TLSv1.2`.",
             expect_result="inconclusive", expect_cases=(("M11.CERTIFICATE_INVALID", "passed"), ("M11.TLS_BASELINE_FAILED", "passed"))),
    Scenario("M11-V31", "Sonda real: certificado autofirmado no confiable", "defectuoso", "R1",
             "fail en M11.CERTIFICATE_INVALID (nunca `verify=False`).",
             active_tests=True, code={"README.md": "x\n"}, evidence=ev([DECRYPT, ROTATION, TAMPER]), reference={}, live=live(cert="self", trust_ca=False), requires=("openssl",),
             live_note="Servidor TLS local con certificado autofirmado y sin CA de confianza.",
             expect_result="fail", expect_cases=(("M11.CERTIFICATE_INVALID", "failed"),), showcase=False),
    Scenario("M11-V32", "Sonda real: el servidor solo negocia hasta TLS 1.2 y la baseline exige 1.3", "defectuoso", "R2",
             "fail en M11.TLS_BASELINE_FAILED.",
             active_tests=True, code={"README.md": "x\n"}, evidence=ev([DECRYPT, ROTATION, TAMPER]), reference={},
             live=live(max_version=ssl.TLSVersion.TLSv1_2, baseline="TLSv1.3"), requires=("openssl",),
             live_note="Servidor TLS local limitado a TLS 1.2; baseline `TLSv1.3`.",
             expect_result="fail", expect_cases=(("M11.TLS_BASELINE_FAILED", "failed"),)),
    Scenario("M11-V33", "Sonda real: el servidor aún acepta TLS 1.0 pero negocia 1.3 con el verificador", "defectuoso", "R2",
             "fail: la baseline exige que el servidor rechace las versiones inferiores, no solo que negocie una alta.",
             active_tests=True, code={"README.md": "x\n"}, evidence=ev([DECRYPT, ROTATION, TAMPER]), reference={},
             live=live(accept_old=True, baseline="TLSv1.2"), requires=("openssl",),
             live_note="Servidor TLS local que admite desde TLS 1.0 (OpenSSL con nivel de seguridad 0); baseline `TLSv1.2`.",
             expect_result="fail", expect_cases=(("M11.TLS_BASELINE_FAILED", "failed"),)),
    Scenario("M11-V34", "Sonda real: puerto cerrado", "ausente", "R6",
             "inconclusive (sin acceso al destino): la ausencia de acceso no es favorable.",
             active_tests=True, code={"README.md": "x\n"}, evidence=ev([DECRYPT, ROTATION, TAMPER]),
             reference={"endpoints": [{"host": "127.0.0.1", "port": 1}], "tls_baseline": BASE},
             expect_result="inconclusive", expect_cases=(("M11.CERTIFICATE_INVALID", "inconclusive"),)),
    Scenario("M11-V35", "Sonda real: destino de metadatos de nube bloqueado", "límite", "R6",
             "La sonda se niega a conectar a direcciones link-local/metadatos (protección SSRF) y lo declara.",
             active_tests=True, code={"README.md": "x\n"}, evidence=ev([DECRYPT, ROTATION, TAMPER]),
             reference={"endpoints": [{"host": "169.254.169.254", "port": 80}], "tls_baseline": BASE},
             expect_result="inconclusive", expect_cases=(("M11.CERTIFICATE_INVALID", "inconclusive"),)),
    Scenario("M11-V36", "Reporte TLS con la etiqueta de versión `TLSv1.0`", "límite", "R2",
             "Una versión que no se puede comparar queda sin conclusión, nunca `pass`.",
             **mk(cases=[obs(TLS_OK, version="TLSv1.0")] + GOOD[1:]),
             expect_result="inconclusive", expect_cases=(("M11.TLS_BASELINE_FAILED", "inconclusive"),)),
    # ---------------- sonda crypto-probe contra una aplicación de prueba local ----------------
    Scenario("M11-V39", "Sonda real: rotación, permisos de descifrado, alteración y revocación sin defectos", "correcto", "R4",
             "pass con origen `executed_by_verifier`: los datos siguen legibles tras rotar, una identidad ajena no descifra, el ciphertext alterado se rechaza y la credencial revocada deja de valer.",
             active_tests=True, code={"README.md": "sin secretos\n"}, evidence=ev([TLS_OK]), reference={"tls_baseline": BASE}, live=app(cases=crypto_cases()),
             live_note="Aplicación sintética local: `/keys/rotate`, `/vault/{id}`, `/vault/verify`, `/logout`.",
             expect_result="pass", expect_origins=(("M11.KEY_ROTATION_FAILED", "executed_by_verifier"), ("M11.DECRYPTION_PERMISSION_EXCESSIVE", "executed_by_verifier"),
                                                   ("M11.CIPHERTEXT_TAMPER_ACCEPTED", "executed_by_verifier"), ("M11.REVOKED_CREDENTIAL_VALID", "executed_by_verifier"))),
    Scenario("M11-V40", "Sonda real: rotación que pierde acceso, ciphertext alterado aceptado y credencial revocada vigente", "defectuoso", "R4",
             "Cada defecto se detecta en su regla.",
             active_tests=True, code={"README.md": "sin secretos\n"}, evidence=ev([TLS_OK]), reference={"tls_baseline": BASE}, live=app("rotation", "tamper", "stale", cases=crypto_cases()),
             expect_result="fail",
             expect_cases=(("M11.KEY_ROTATION_FAILED", "failed"), ("M11.CIPHERTEXT_TAMPER_ACCEPTED", "failed"), ("M11.REVOKED_CREDENTIAL_VALID", "failed"))),
    Scenario("M11-V41", "Sonda real: una identidad sin permiso descifra", "defectuoso", "R4",
             "fail en M11.DECRYPTION_PERMISSION_EXCESSIVE.",
             active_tests=True, code={"README.md": "sin secretos\n"}, evidence=ev([TLS_OK]), reference={"tls_baseline": BASE}, live=app("decrypt", cases=crypto_cases()),
             expect_result="fail", expect_cases=(("M11.DECRYPTION_PERMISSION_EXCESSIVE", "failed"),)),
    # ---------------- pares de aserciones: favorables y ausencias (2026-12) ----------------
    Scenario("M11-V42", "Almacén con datos clasificados cifrado en reposo con evidencia referenciada", "correcto", "R7",
             "passed en M11.AT_REST_ENCRYPTION_NOT_EVIDENCED (declaración aportada; la adecuación al riesgo es humana).",
             **mk(cases=GOOD + [{"case_id": "s1", "kind": "data_store", "observations": {"store_id": "db", "holds_classified_data": True,
                                                                                        "at_rest_protection": "encryption", "evidence_ref": "EV-SINT-KMS-1"}}]),
             expect_result="pass", expect_cases=(("M11.AT_REST_ENCRYPTION_NOT_EVIDENCED", "passed"),),
             expect_no=(("M11.AT_REST_ENCRYPTION_NOT_EVIDENCED", "review_required"), ("M11.AT_REST_ENCRYPTION_NOT_EVIDENCED", "failed"))),
    Scenario("M11-V43", "Almacén con datos clasificados sin declarar protección en reposo", "ausente", "R7",
             "Sin protección declarada ni evidencia no se aprueba: queda para revisión.",
             **mk(cases=GOOD + [{"case_id": "s1", "kind": "data_store", "observations": {"store_id": "db", "holds_classified_data": True}}]),
             expect_result="review_required", expect_cases=(("M11.AT_REST_ENCRYPTION_NOT_EVIDENCED", "review_required"),),
             expect_no=(("M11.AT_REST_ENCRYPTION_NOT_EVIDENCED", "passed"),)),
    Scenario("M11-V44", "Android sin tráfico en claro y no depurable", "correcto", "R7",
             "passed en M11.CLEARTEXT_OR_INSECURE_CLIENT, con el límite de que no hay conector de dispositivo.",
             **mk(code={"android/AndroidManifest.xml": '<manifest xmlns:android="http://schemas.android.com/apk/res/android"><application android:usesCleartextTraffic="false" android:debuggable="false"/></manifest>'}),
             expect_result="pass", expect_cases=(("M11.CLEARTEXT_OR_INSECURE_CLIENT", "passed"),),
             expect_no=(("M11.CLEARTEXT_OR_INSECURE_CLIENT", "failed"),), expect_limits=("no hay conector de dispositivo",)),
    Scenario("M11-V45", "Sin manifiestos nativos en el repositorio", "ausente", "R7",
             "Sin cliente nativo examinable la regla no se evalúa: nunca `passed`.",
             **mk(),
             expect_result="pass", expect_no=(("M11.CLEARTEXT_OR_INSECURE_CLIENT", "passed"), ("M11.CLEARTEXT_OR_INSECURE_CLIENT", "failed"))),
    Scenario("M11-V46", "Credencial revocada rechazada", "correcto", "R7",
             "passed en M11.REVOKED_CREDENTIAL_VALID (evidencia aportada).",
             **mk(cases=GOOD + [{"case_id": "r", "kind": "credential_revocation", "observations": {"revoked_still_valid": False}}]),
             expect_result="pass", expect_cases=(("M11.REVOKED_CREDENTIAL_VALID", "passed"),), expect_no=(("M11.REVOKED_CREDENTIAL_VALID", "failed"),)),
    Scenario("M11-V47", "Caso de revocación sin la observación `revoked_still_valid`", "ausente", "R7",
             "Sin observar el rechazo de la credencial revocada no puede aprobarse: inconclusive.",
             **mk(cases=GOOD + [{"case_id": "r", "kind": "credential_revocation", "observations": {}}]),
             # Brecha corregida (2026-12-15, aprobada): antes `pass` con el caso `passed` (conforms=False, m11_crypto.py:234-235).
             expect_result="inconclusive", expect_cases=(("M11.REVOKED_CREDENTIAL_VALID", "inconclusive"),),
             expect_no=(("M11.REVOKED_CREDENTIAL_VALID", "passed"), ("M11.REVOKED_CREDENTIAL_VALID", "failed"))),
    Scenario("M11-V48", "Producción y pruebas con credenciales distintas", "correcto", "R7",
             "passed en M11.ENVIRONMENT_CREDENTIALS_SHARED (evidencia aportada).",
             **mk(cases=GOOD + [{"case_id": "e", "kind": "env_separation", "observations": {"environments": [{"name": "prod", "credential_ref": "k1"}, {"name": "test", "credential_ref": "k2"}]}}]),
             expect_result="pass", expect_cases=(("M11.ENVIRONMENT_CREDENTIALS_SHARED", "passed"),), expect_no=(("M11.ENVIRONMENT_CREDENTIALS_SHARED", "failed"),)),
    Scenario("M11-V49", "Separación de entornos sin credenciales declaradas", "ausente", "R7",
             "Sin `credential_ref` por entorno no se concluye: inconclusive.",
             **mk(cases=GOOD + [{"case_id": "e", "kind": "env_separation", "observations": {"environments": [{"name": "prod"}, {"name": "test"}]}}]),
             expect_result="inconclusive", expect_cases=(("M11.ENVIRONMENT_CREDENTIALS_SHARED", "inconclusive"),),
             expect_no=(("M11.ENVIRONMENT_CREDENTIALS_SHARED", "passed"),)),
    # ---------------- P3: pares con sonda crypto-probe (favorable vivo; adversos vivos en M11-V40 y V41) ----------------
    Scenario("M11-V50", "Sonda real: identidad ajena sin descifrado y ciphertext alterado rechazado", "correcto", "R4",
             "passed con origen `executed_by_verifier` en M11.DECRYPTION_PERMISSION_EXCESSIVE (bob recibe 403 en `/vault/v-alice`) y M11.CIPHERTEXT_TAMPER_ACCEPTED (`/vault/verify` responde 400).",
             active_tests=True, code={"README.md": "sin secretos\n"}, evidence=ev([TLS_OK]), reference={"tls_baseline": BASE}, live=app(cases=crypto_cases()),
             live_note="Aplicación sintética local sin defectos: `/vault/{id}` y `/vault/verify`.",
             expect_result="pass",
             expect_cases=(("M11.DECRYPTION_PERMISSION_EXCESSIVE", "passed"), ("M11.CIPHERTEXT_TAMPER_ACCEPTED", "passed"), ("M11.REVOKED_CREDENTIAL_VALID", "passed")),
             expect_origins=(("M11.DECRYPTION_PERMISSION_EXCESSIVE", "executed_by_verifier"), ("M11.CIPHERTEXT_TAMPER_ACCEPTED", "executed_by_verifier")),
             expect_no=(("M11.DECRYPTION_PERMISSION_EXCESSIVE", "failed"), ("M11.CIPHERTEXT_TAMPER_ACCEPTED", "failed"), ("M11.REVOKED_CREDENTIAL_VALID", "inconclusive"))),
]
