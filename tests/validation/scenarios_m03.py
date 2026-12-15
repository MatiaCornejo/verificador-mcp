"""Escenarios de validación de M03 (datos productivos en pruebas, SPEC §12)."""
import hashlib

from fixtures_common import PII, RUT_OK
from framework import Requirement, Scenario

CHECK = "M03"
TITLE = "M03: datos productivos en pruebas"
SPEC_SECTION = "§12"
TOOL = "validate_test_data"

SAFEGUARDS = ["encrypted", "retention_limit"]
RUT_REAL = "12.345.678-5"  # RUT con dígito verificador válido
HEX = "5f4dcc3b5aa765d61d8327deb882cf99"


def sha(t: str) -> str:
    return "sha256:" + hashlib.sha256(t.encode()).hexdigest()


def case(name: str, text: str, prov: dict | None, **ref_extra):
    """(evidence, reference) con un dataset `name`.csv y su entrada de manifiesto."""
    ev = {f"{name}.csv": text}
    if prov is not None:
        item = {"dataset_id": name, "sha256": sha(text), **prov}
        ev["provenance.json"] = {"artifact_revision": "release-12", "scope_id": "scope1", "items": [item]}
    ref = {"datasets": [{"dataset_id": name, "path": f"{name}.csv"}], "required_safeguards": SAFEGUARDS, **ref_extra}
    return ev, ref


def mk(name, text, prov, **kw):
    ev, ref = case(name, text, prov)
    return dict(evidence=ev, reference=ref, **kw)


REQUIREMENTS = [
    Requirement("R1", "§12 ¶2", "Validar la correspondencia del manifiesto con el hash del dataset examinado.", ("M03.MANIFEST_HASH_MISMATCH",)),
    Requirement("R2", "§12 ¶2", "Detectar identificadores con reglas declaradas y muestreo acotado; reportar el tamaño inspeccionado.", ("M03.IDENTIFIERS_IN_SYNTHETIC",)),
    Requirement("R3", "§12 ¶2", "Una copia declarada productiva sin la autorización o salvaguardas requeridas genera hallazgo.", ("M03.PRODUCTION_COPY_UNAUTHORIZED",)),
    Requirement("R4", "§12 ¶2", "Procedencia desconocida queda pendiente.", ("M03.PROVENANCE_UNKNOWN",)),
    Requirement("R5", "§12 ¶3", "No considerar sintético un dataset solo porque el detector no halló patrones.", ("M03.IDENTIFIERS_IN_SYNTHETIC",)),
    Requirement("R6", "§12 ¶3", "No considerar anónimo un identificador sustituido por un hash; la suficiencia de anonimización requiere revisión humana.", ("M03.PSEUDONYM_AS_ANONYMOUS",)),
    Requirement("R7", "§12 ¶4", "Reportar cada diferencia sin adjuntar el dump.", ()),
    Requirement("R8", "§6 y §12", "Sin manifiesto, sin dataset o con evidencia de otra revisión no hay `pass`.", ()),
]

EVIDENCE = [
    ("`provenance.json` (lista o envoltura con `artifact_revision`/`scope_id`)", "Operador", "R1, R3, R4, R6", "Ausente: no se evalúa (límite); de otra revisión: `inconclusive`", "M03-V19"),
    ("Datasets/fixtures/dumps (`reference.M03.datasets[].path` en el conjunto de evidencia)", "Operador", "R1, R2", "Dataset ausente: `inconclusive`", "M03-V18"),
    ("`reference.M03.required_safeguards`", "Operador", "R3", "Sin lista, solo se exige `authorization_ref`", "M03-V06"),
    ("`reference.PII` (opcional)", "Operador", "R2", "Sin ella solo se buscan RUT válidos y correos fuera de dominios de ejemplo", "M03-V15"),
]

NOTES = [
    "Verificador vincula las cinco reglas a C12 y distribuye sus predicados entre F03.I05 y F10.I03.",
    "La lista de transformaciones que cuentan como seudonimización (`hash`, `sha256`, `md5`, `pseudonymize`, `tokenize`, `mask`…) y los dominios de correo sintéticos están fijados en el código, no en la referencia del operador.",
]

SCENARIOS = [
    # ---------------- R1/R2: sintético correcto y hash ----------------
    Scenario("M03-V01", "Dataset sintético con procedencia y hash correctos", "correcto", "R2",
             "pass; el texto reporta el tamaño inspeccionado.",
             **mk("syn", "id,email\n1,a@example.com\n", {"provenance": "synthetic"}),
             expect_result="pass", expect_cases=(("M03.MANIFEST_HASH_MISMATCH", "passed"), ("M03.IDENTIFIERS_IN_SYNTHETIC", "passed"))),
    Scenario("M03-V02", "El manifiesto declara otro hash que el dataset", "defectuoso", "R1",
             "fail en M03.MANIFEST_HASH_MISMATCH.",
             evidence={"d.csv": "a\n1\n", "provenance.json": {"artifact_revision": "release-12", "scope_id": "scope1",
                                                              "items": [{"dataset_id": "d", "sha256": "sha256:" + "0" * 64, "provenance": "synthetic"}]}},
             reference={"datasets": [{"dataset_id": "d", "path": "d.csv"}], "required_safeguards": SAFEGUARDS},
             expect_result="fail", expect_cases=(("M03.MANIFEST_HASH_MISMATCH", "failed"),)),
    Scenario("M03-V03", "Dataset ausente en el conjunto de evidencia", "ausente", "R8",
             "inconclusive: no se puede calcular el hash de un dataset ausente.",
             evidence={"provenance.json": {"artifact_revision": "release-12", "scope_id": "scope1",
                                           "items": [{"dataset_id": "d", "sha256": "sha256:" + "0" * 64, "provenance": "synthetic"}]}},
             reference={"datasets": [{"dataset_id": "d", "path": "d.csv"}], "required_safeguards": SAFEGUARDS},
             expect_result="inconclusive", expect_cases=(("M03.MANIFEST_HASH_MISMATCH", "inconclusive"),)),
    # ---------------- R4: procedencia ----------------
    Scenario("M03-V04", "Procedencia declarada `unknown`", "límite", "R4",
             "review_required: queda pendiente de decisión humana.",
             **mk("d", "x\n1\n", {"provenance": "unknown"}),
             expect_result="review_required", expect_cases=(("M03.PROVENANCE_UNKNOWN", "review_required"),)),
    Scenario("M03-V05", "Dataset sin entrada en el manifiesto", "límite", "R4",
             "review_required: sin manifiesto la procedencia es desconocida.",
             evidence={"d.csv": "x\n1\n", "provenance.json": {"artifact_revision": "release-12", "scope_id": "scope1", "items": []}},
             reference={"datasets": [{"dataset_id": "d", "path": "d.csv"}], "required_safeguards": SAFEGUARDS},
             expect_result="review_required", expect_cases=(("M03.PROVENANCE_UNKNOWN", "review_required"),)),
    Scenario("M03-V06", "Procedencia desconocida con un RUT real dentro", "defectuoso", "R4",
             "Aunque la procedencia quede pendiente, un identificador real visible se reporta (sin reproducir el valor).",
             **mk("d", f"rut\n{RUT_REAL}\n", {"provenance": "unknown"}),
             expect_result="review_required", expect_cases=(("M03.PROVENANCE_UNKNOWN", "review_required"), ("M03.IDENTIFIERS_IN_SYNTHETIC", "review_required")),
             forbid_in_report=(RUT_REAL,)),
    # ---------------- R3: copia productiva ----------------
    Scenario("M03-V07", "Copia productiva sin autorización", "defectuoso", "R3",
             "fail en M03.PRODUCTION_COPY_UNAUTHORIZED.",
             **mk("prod", "id,email\n1,juan@gmail.com\n", {"provenance": "production_copy"}),
             expect_result="fail", expect_cases=(("M03.PRODUCTION_COPY_UNAUTHORIZED", "failed"),),
             expect_points=(("F10", "F10.I03", "fail"),)),
    Scenario("M03-V08", "Copia productiva con autorización pero sin las salvaguardas exigidas", "defectuoso", "R3",
             "fail: faltan las salvaguardas de la referencia.",
             **mk("prod", "id\n1\n", {"provenance": "production_copy", "authorization_ref": "DEC-9", "safeguards": ["encrypted"]}),
             expect_result="fail", expect_cases=(("M03.PRODUCTION_COPY_UNAUTHORIZED", "failed"),)),
    Scenario("M03-V09", "Copia productiva con autorización y salvaguardas", "límite", "R3",
             "review_required: la autorización referenciada no se verifica (autenticidad).",
             **mk("prod", "id\n1\n", {"provenance": "production_copy", "authorization_ref": "DEC-9", "safeguards": SAFEGUARDS}),
             expect_result="review_required", expect_cases=(("M03.PRODUCTION_COPY_UNAUTHORIZED", "review_required"),)),
    # ---------------- R2/R5: identificadores en sintético ----------------
    Scenario("M03-V10", "Dataset declarado sintético con un RUT real", "defectuoso", "R5",
             "review_required: no basta con declarar sintético; el valor no se reproduce.",
             **mk("syn", f"rut\n{RUT_REAL}\n", {"provenance": "synthetic"}),
             expect_result="review_required", expect_cases=(("M03.IDENTIFIERS_IN_SYNTHETIC", "review_required"),), forbid_in_report=(RUT_REAL,), showcase=True,
             expect_points=(("F03", "F03.I05", "review_required"),)),
    Scenario("M03-V11", "Dataset declarado sintético con un correo de dominio real", "defectuoso", "R7",
             "review_required por EMAIL_NO_SINTETICO; la diferencia se reporta sin adjuntar el valor ni el dump.",
             **mk("syn", "email\njuan@gmail.com\n", {"provenance": "synthetic"}),
             expect_result="review_required", expect_cases=(("M03.IDENTIFIERS_IN_SYNTHETIC", "review_required"),), forbid_in_report=("juan@gmail.com",)),
    Scenario("M03-V12", "Correo de un dominio que solo termina en `example.com`", "defectuoso", "R5",
             "Un dominio ajeno como `notexample.com` es real y no se acepta como sintético.",
             **mk("syn", "email\njuan@notexample.com\n", {"provenance": "synthetic"}),
             expect_result="review_required", expect_cases=(("M03.IDENTIFIERS_IN_SYNTHETIC", "review_required"),)),
    Scenario("M03-V13", "Identificador real después del primer MiB", "límite", "R2",
             "Detectar el identificador más allá del primer MiB.",
             **mk("big", ("x,y\n" * 300000) + f"rut\n{RUT_REAL}\n", {"provenance": "synthetic"}),
             expect_result="review_required", expect_cases=(("M03.IDENTIFIERS_IN_SYNTHETIC", "review_required"),), expect_limits=("Muestreo acotado",)),
    Scenario("M03-V14", "Tarjeta con Luhn válido y patrones del operador", "defectuoso", "R2",
             "Con `reference.PII` los patrones validados del operador se suman a las reglas fijas.",
             **mk("syn", "card\n4111 1111 1111 1111\n", {"provenance": "synthetic"}), top_reference={"PII": PII},
             expect_result="review_required", expect_cases=(("M03.IDENTIFIERS_IN_SYNTHETIC", "review_required"),), forbid_in_report=("4111 1111 1111 1111",)),
    Scenario("M03-V15", "Tarjeta con Luhn válido sin `reference.PII`", "límite", "R5",
             "Sin patrones del operador solo rigen RUT y correo: el `pass` no prueba que el dataset sea sintético.",
             **mk("syn", "card\n4111 1111 1111 1111\n", {"provenance": "synthetic"}),
             expect_result="pass", expect_cases=(("M03.IDENTIFIERS_IN_SYNTHETIC", "passed"),)),
    # ---------------- R6: seudonimización ----------------
    Scenario("M03-V16", "Seudonimización por hash presentada como anónima", "defectuoso", "R6",
             "fail en M03.PSEUDONYM_AS_ANONYMOUS.",
             **mk("a", "id\nabc123\n", {"provenance": "synthetic", "claimed_anonymous": True, "transformations": ["sha256"]}),
             expect_result="fail", expect_cases=(("M03.PSEUDONYM_AS_ANONYMOUS", "failed"),)),
    Scenario("M03-V17", "Anónimo con valores que son hashes pero sin declarar la transformación", "defectuoso", "R6",
             "No considerar anónimo un identificador sustituido por un hash, aunque la transformación no se declare: review_required.",
             **mk("a", f"id\n{HEX}\n", {"provenance": "synthetic", "claimed_anonymous": True}),
             expect_result="review_required", expect_cases=(("M03.PSEUDONYM_AS_ANONYMOUS", "review_required"),)),
    Scenario("M03-V18", "Anónimo declarado con una técnica no listada: revisión humana de la anonimización", "límite", "R6",
             "La suficiencia de anonimización y el riesgo de reidentificación requieren revisión humana: queda review_required.",
             **mk("a", "id\n1\n", {"provenance": "anonymized", "claimed_anonymous": True, "transformations": ["generalization"]}),
             expect_result="review_required", expect_cases=(("M03.PSEUDONYM_AS_ANONYMOUS", "review_required"),)),
    Scenario("M03-V19", "Dataset `anonymized` con un RUT real dentro", "defectuoso", "R5",
             "Un dataset presentado como anónimo con un identificador visible se reporta.",
             **mk("a", f"rut\n{RUT_REAL}\n", {"provenance": "anonymized", "claimed_anonymous": True, "transformations": ["generalization"]}),
             expect_result="review_required", expect_cases=(("M03.IDENTIFIERS_IN_SYNTHETIC", "review_required"),), forbid_in_report=(RUT_REAL,)),
    # ---------------- R8: ausencias ----------------
    Scenario("M03-V20", "Sin `provenance.json`", "ausente", "R8",
             "Sin manifiesto no se evalúa: límite declarado y nunca `pass`.",
             evidence={"d.csv": "x\n1\n"}, reference={"datasets": [{"dataset_id": "d", "path": "d.csv"}], "required_safeguards": SAFEGUARDS},
             expect_result="inconclusive", expect_no=(("M03.PROVENANCE_UNKNOWN", "passed"),), expect_limits=("Sin manifiesto de procedencia",)),
    Scenario("M03-V21", "Manifiesto de otra revisión", "ausente", "R8",
             "inconclusive: la evidencia de otra revisión no se hereda.",
             evidence={"d.csv": "x\n1\n", "provenance.json": {"artifact_revision": "otra", "scope_id": "scope1", "items": [{"dataset_id": "d", "sha256": "x", "provenance": "synthetic"}]}},
             reference={"datasets": [{"dataset_id": "d", "path": "d.csv"}], "required_safeguards": SAFEGUARDS},
             expect_result="inconclusive", expect_cases=(("M03.PROVENANCE_UNKNOWN", "inconclusive"),)),
    Scenario("M03-V22", "Manifiesto como lista simple (sin revisión)", "límite", "R8",
             "Se acepta y se declara que la revisión no está acreditada.",
             evidence={"d.csv": "a@example.com\n", "provenance.json": [{"dataset_id": "d", "sha256": sha("a@example.com\n"), "provenance": "synthetic"}]},
             reference={"datasets": [{"dataset_id": "d", "path": "d.csv"}], "required_safeguards": SAFEGUARDS},
             bind_lists=False, expect_result="inconclusive", expect_limits=("provenance.json sin artifact_revision",)),
    Scenario("M03-V23", "Dataset declarado sintético pero ausente: las reglas restantes no se aprueban por ausencia", "ausente", "R8",
             "Un dataset que no se pudo leer no debe contarse como 'ningún dataset sintético' en las demás reglas.",
             evidence={"provenance.json": {"artifact_revision": "release-12", "scope_id": "scope1",
                                           "items": [{"dataset_id": "d", "sha256": "sha256:" + "0" * 64, "provenance": "synthetic"}]}},
             reference={"datasets": [{"dataset_id": "d", "path": "d.csv"}], "required_safeguards": SAFEGUARDS},
             expect_result="inconclusive", expect_cases=(("M03.IDENTIFIERS_IN_SYNTHETIC", "inconclusive"),), expect_no=(("M03.IDENTIFIERS_IN_SYNTHETIC", "passed"),)),
    Scenario("M03-V24", "Sin datasets en la referencia", "ausente", "R8",
             "Sin datasets de referencia no se evalúa nada.",
             evidence={"provenance.json": {"artifact_revision": "release-12", "scope_id": "scope1", "items": []}}, reference={},
             expect_result="inconclusive", expect_limits=("Sin manifiesto de procedencia o datasets de referencia",)),
    # ---------------- pares de aserciones: caso favorable y ausencia por regla ----------------
    Scenario("M03-V25", "Todos los datasets declaran procedencia (sintético con hash coincidente)", "correcto", "R4",
             "passed en M03.PROVENANCE_UNKNOWN: ningún dataset con procedencia desconocida.",
             **mk("syn", "id,email\n1,a@example.com\n", {"provenance": "synthetic"}),
             expect_result="pass", expect_cases=(("M03.PROVENANCE_UNKNOWN", "passed"),)),
    Scenario("M03-V26", "Solo datasets sintéticos: ninguna copia productiva que autorizar", "correcto", "R3",
             "passed en M03.PRODUCTION_COPY_UNAUTHORIZED por ausencia de copias productivas (una copia autorizada queda review_required, M03-V09).",
             **mk("syn", "id,email\n1,b@example.org\n", {"provenance": "synthetic"}),
             expect_result="pass", expect_cases=(("M03.PRODUCTION_COPY_UNAUTHORIZED", "passed"),)),
    Scenario("M03-V27", "Dataset seudonimizado declarado como tal, no presentado como anónimo", "correcto", "R6",
             "passed en M03.PSEUDONYM_AS_ANONYMOUS: la seudonimización no se presenta como anonimización.",
             **mk("ps", f"id\n{HEX}\n", {"provenance": "pseudonymized", "claimed_anonymous": False, "transformations": ["sha256"]}),
             expect_result="pass", expect_cases=(("M03.PSEUDONYM_AS_ANONYMOUS", "passed"),), expect_no=(("M03.PSEUDONYM_AS_ANONYMOUS", "failed"),)),
    Scenario("M03-V28", "Dataset del manifiesto no aportado: procedencia, copia productiva y seudonimización sin conclusión", "ausente", "R8",
             "Con el dataset ausente no se afirma ninguna de las tres reglas: inconclusive, nunca passed.",
             evidence={"provenance.json": {"artifact_revision": "release-12", "scope_id": "scope1",
                                           "items": [{"dataset_id": "d", "sha256": "sha256:" + "0" * 64, "provenance": "production_copy"}]}},
             reference={"datasets": [{"dataset_id": "d", "path": "d.csv"}], "required_safeguards": SAFEGUARDS},
             expect_result="inconclusive",
             expect_cases=(("M03.PROVENANCE_UNKNOWN", "inconclusive"), ("M03.PRODUCTION_COPY_UNAUTHORIZED", "inconclusive"), ("M03.PSEUDONYM_AS_ANONYMOUS", "inconclusive")),
             expect_no=(("M03.PROVENANCE_UNKNOWN", "passed"), ("M03.PRODUCTION_COPY_UNAUTHORIZED", "passed"), ("M03.PSEUDONYM_AS_ANONYMOUS", "passed"))),
]
