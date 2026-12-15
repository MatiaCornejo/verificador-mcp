"""M03: datos productivos en pruebas (SPEC §12)."""
from __future__ import annotations

import hashlib
import re

from ..contracts import CaseStatus as S, EvidenceOrigin as O
from ..readers import pii
from ..registry import register
from .base import Ctx, RuleSpec, ValidationCheck

SAMPLE_BYTES = 8 * 1024 * 1024
SYNTH_EMAIL_DOMAINS = ("example.com", "example.org", "example.net")  # dominio exacto o subdominio
SYNTH_EMAIL_SUFFIXES = (".test", ".invalid", ".example")
HEX_DIGEST = re.compile(r"\b(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64})\b")
EMAIL = re.compile(r"(?<![\w.+-])[\w.+-]+@([\w-]+\.[\w.-]+)")
RUT = re.compile(r"\b(\d{1,2})\.?(\d{3})\.?(\d{3})-([\dkK])\b")
PSEUDO_TRANSFORMS = {"hash", "sha256", "md5", "pseudonymize", "pseudonymise", "tokenize", "mask"}


def rut_valid(m: re.Match) -> bool:
    body = m.group(1) + m.group(2) + m.group(3)
    s, f = 0, 2
    for d in reversed(body):
        s += int(d) * f
        f = 2 if f == 7 else f + 1
    r = 11 - s % 11
    dv = "0" if r == 11 else "K" if r == 10 else str(r)
    return dv == m.group(4).upper()


def scan_identifiers(text: str) -> list[str]:
    kinds = []
    for m in RUT.finditer(text):
        if rut_valid(m):
            kinds.append("RUT_VALIDO")
            break
    for m in EMAIL.finditer(text):
        dom = m.group(1).lower()
        if not (any(dom == d or dom.endswith("." + d) for d in SYNTH_EMAIL_DOMAINS) or dom.endswith(SYNTH_EMAIL_SUFFIXES)):
            kinds.append("EMAIL_NO_SINTETICO")
            break
    return kinds


class M03(ValidationCheck):
    check_id = "M03"
    version = "1.1.0"
    method = "S+M"
    inputs = ("reference.M03.datasets", "evidence: provenance.json", "datasets autorizados")
    rules = (
        RuleSpec("M03.MANIFEST_HASH_MISMATCH", "El hash del dataset coincide con el manifiesto de procedencia.", ("provenance.json", "dataset")),
        RuleSpec("M03.PROVENANCE_UNKNOWN", "Todo dataset declara procedencia.", ("provenance.json",),
                 human_review="Procedencia desconocida queda pendiente de decisión humana."),
        RuleSpec("M03.PRODUCTION_COPY_UNAUTHORIZED", "Una copia productiva tiene autorización y salvaguardas requeridas.", ("provenance.json", "required_safeguards"),
                 recommendation="Aportar la decisión de autorización o reemplazar por datos sintéticos."),
        RuleSpec("M03.IDENTIFIERS_IN_SYNTHETIC", "Un dataset sintético no contiene identificadores reales según reglas declaradas.", ("dataset",),
                 human_review="Que no se hallen patrones no prueba que sea sintético."),
        RuleSpec("M03.PSEUDONYM_AS_ANONYMOUS", "Seudonimización no se presenta como anonimización.", ("provenance.json",),
                 human_review="Suficiencia de anonimización y riesgo de reidentificación."),
    )

    @staticmethod
    def _identifiers(ctx: Ctx, sample: str) -> list[str]:
        kinds = scan_identifiers(sample)
        reg = ctx.pii_registry()
        if reg.patterns:
            kinds += [f"{t}_VALIDADO" for t, d in pii.summarize(pii.detect_lines(sample, reg)).items() if d["validated"]]
        return kinds

    def inspect(self, ctx: Ctx) -> None:
        prov, problem = ctx.bound_list("provenance.json")
        datasets = ctx.ref.get("datasets", [])
        if problem:
            ctx.case("M03.PROVENANCE_UNKNOWN", S.inconclusive, "manifiesto de la revisión examinada", problem, O.provided_report, reason=problem)
            return
        if prov is None or not datasets:
            ctx.limit("Sin manifiesto de procedencia o datasets de referencia: no se puede evaluar M03.")
            return
        by_id = {p.get("dataset_id"): p for p in prov}
        required = set(ctx.ref.get("required_safeguards", []))
        ctx.limit(f"Muestreo acotado: se inspeccionan hasta {SAMPLE_BYTES} bytes por dataset; reglas: RUT con dígito verificador válido y correos fuera de dominios sintéticos.")
        skipped = 0
        for ds in datasets:
            did = ds["dataset_id"]
            m = by_id.get(did)
            ev = [ctx.evidence_id(ds["path"])]
            data = ctx.read_evidence(ds["path"])
            if data is None:
                skipped += 1
                ctx.case("M03.MANIFEST_HASH_MISMATCH", S.inconclusive, "Dataset disponible para hash", f"{did}: dataset no accesible", reason="dataset ausente", evidence_ids=ev)
                continue
            try:
                sample = data[:SAMPLE_BYTES].decode("utf-8")
            except UnicodeDecodeError:
                sample = data[:SAMPLE_BYTES].decode("utf-8", "replace")
                complete = False
            else:
                complete = bool(sample.strip()) and len(data) <= SAMPLE_BYTES
            unknown = m is None or not m.get("provenance") or m.get("provenance") == "unknown"
            if unknown:
                ctx.case("M03.PROVENANCE_UNKNOWN", S.review_required, "Procedencia declarada", f"{did}: procedencia desconocida o sin manifiesto", O.provided_report, ev)
                kinds = self._identifiers(ctx, sample)
                if kinds:
                    ctx.case("M03.IDENTIFIERS_IN_SYNTHETIC", S.review_required, "sin identificadores reales",
                             f"{did}: procedencia desconocida y contiene {sorted(set(kinds))}", O.provided_report, ev)
                continue
            h = hashlib.sha256(data).hexdigest()
            declared = str(m.get("sha256", "")).replace("sha256:", "")
            if declared != h:
                ctx.case("M03.MANIFEST_HASH_MISMATCH", S.failed, "hash del manifiesto == hash del dataset", f"{did}: el manifiesto declara otro hash", O.provided_report, ev)
            else:
                ctx.case("M03.MANIFEST_HASH_MISMATCH", S.passed, "hash coincide", f"{did}: hash coincide ({len(data)} bytes para hash)", O.provided_report, ev)
            prov_kind = m["provenance"]
            if prov_kind == "production_copy":
                missing = sorted(required - set(m.get("safeguards", [])))
                if not m.get("authorization_ref") or missing:
                    ctx.case("M03.PRODUCTION_COPY_UNAUTHORIZED", S.failed, "autorización y salvaguardas",
                             f"{did}: copia productiva sin autorización" + (f" o salvaguardas {missing}" if missing else ""), O.provided_report, ev)
                else:
                    ctx.case("M03.PRODUCTION_COPY_UNAUTHORIZED", S.review_required, "autorización verificada",
                             f"{did}: copia productiva con autorización referenciada ({m['authorization_ref']}); autenticidad no verificada", O.provided_report, ev)
            elif prov_kind in ("synthetic", "anonymized", "pseudonymized"):  # lo que se presenta como sintético o anonimizado no debe contener identificadores reales
                kinds = self._identifiers(ctx, sample)
                if kinds:
                    ctx.case("M03.IDENTIFIERS_IN_SYNTHETIC", S.review_required, "sin identificadores reales",
                             f"{did}: declarado {prov_kind} pero contiene {sorted(set(kinds))}", O.provided_report, ev)
                elif not complete:
                    ctx.case("M03.IDENTIFIERS_IN_SYNTHETIC", S.inconclusive, "dataset completo y legible",
                             f"{did}: {min(len(data), SAMPLE_BYTES)}/{len(data)} bytes, muestra parcial, vacía o UTF-8 inválido",
                             O.provided_report, ev, reason="cobertura incompleta")
                else:
                    ctx.case("M03.IDENTIFIERS_IN_SYNTHETIC", S.passed, "sin identificadores reales en la muestra",
                             f"{did}: no se hallaron patrones en {min(len(data), SAMPLE_BYTES)} bytes (no prueba que sea {prov_kind})", O.provided_report, ev)
            if m.get("claimed_anonymous"):
                declared_pseudo = PSEUDO_TRANSFORMS & {t.lower() for t in m.get("transformations", [])}
                if declared_pseudo:
                    ctx.case("M03.PSEUDONYM_AS_ANONYMOUS", S.failed, "seudonimización no presentada como anónima",
                             f"{did}: declarado anónimo con transformaciones {sorted(m['transformations'])}", O.provided_report, ev)
                elif HEX_DIGEST.search(sample):
                    ctx.case("M03.PSEUDONYM_AS_ANONYMOUS", S.review_required, "valores sustituidos por un resumen no presentados como anónimos",
                             f"{did}: declarado anónimo pero la muestra contiene valores con forma de resumen hash (32/40/64 hex)", O.provided_report, ev)
                else:
                    ctx.case("M03.PSEUDONYM_AS_ANONYMOUS", S.review_required, "suficiencia de anonimización revisada por una persona",
                             f"{did}: declarado anónimo; la suficiencia de la anonimización y el riesgo de reidentificación los revisa una persona", O.provided_report, ev)
        # Reglas evaluadas sin ocurrencias: se declara explícitamente (no es una regla omitida)
        evaluated = {c.rule_id for c in ctx.cases}
        for rid, text in (
            ("M03.PROVENANCE_UNKNOWN", "todos los datasets declaran procedencia"),
            ("M03.PRODUCTION_COPY_UNAUTHORIZED", "ningún dataset declarado como copia productiva"),
            ("M03.IDENTIFIERS_IN_SYNTHETIC", "ningún dataset declarado sintético"),
            ("M03.PSEUDONYM_AS_ANONYMOUS", "ningún dataset declarado anónimo por seudonimización"),
        ):
            if rid not in evaluated:
                if skipped:
                    ctx.case(rid, S.inconclusive, "todos los datasets examinados", f"{skipped} dataset(s) no accesibles: no puede afirmarse '{text}'", O.provided_report, reason="dataset ausente")
                else:
                    ctx.case(rid, S.passed, "sin ocurrencias evaluadas", text, O.provided_report)


register(M03())
