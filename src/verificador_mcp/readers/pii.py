"""Motor de detección de PII con criterios del operador (`reference.PII`).

Los patrones, palabras clave de campo y excepciones los aporta la referencia (org-baseline); el
código sólo trae los algoritmos de validación (dígito verificador, Luhn), que no son criterios.
Una detección devuelve tipo, confianza y posición, nunca el valor.
"""
from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field
from typing import Optional


# --- validadores (algoritmos, no umbrales) --------------------------------------------------
def rut_cl_modulo11(rut: str) -> bool:
    limpio = re.sub(r"[.\-\s]", "", rut).upper()
    if len(limpio) < 2 or not limpio[:-1].isdigit():
        return False
    cuerpo, dv = limpio[:-1], limpio[-1]
    if set(cuerpo) == {"0"}:  # 00000000 pasa el módulo 11 pero es un marcador, no un RUT
        return False
    suma, mult = 0, 2
    for d in reversed(cuerpo):
        suma += int(d) * mult
        mult = mult + 1 if mult < 7 else 2
    return {11: "0", 10: "K"}.get(11 - suma % 11, str(11 - suma % 11)) == dv


def luhn(numero: str) -> bool:
    digitos = [int(d) for d in re.sub(r"\D", "", numero)]
    if len(digitos) < 12:
        return False
    for i in range(len(digitos) - 2, -1, -2):
        d = digitos[i] * 2
        digitos[i] = d - 9 if d > 9 else d
    return sum(digitos) % 10 == 0


# (prefijos IIN, largos válidos) por red: Luhn solo descarta ~90% de números al azar.
_REDES_TARJETA = (
    (("4",), (13, 16, 19)),
    (tuple(str(n) for n in range(51, 56)) + tuple(str(n) for n in range(2221, 2721)), (16,)),
    (("34", "37"), (15,)),
    (("6011", "65") + tuple(str(n) for n in range(644, 650)), (16, 17, 18, 19)),
    (("62",), (16, 17, 18, 19)),
    (tuple(str(n) for n in range(3528, 3590)), (16, 17, 18, 19)),
    (tuple(str(n) for n in range(300, 306)) + ("36", "38", "39"), (14, 15, 16, 17, 18, 19)),
    (("5018", "5020", "5038", "6304", "6759", "6761", "6762", "6763"), (12, 13, 14, 15, 16, 17, 18, 19)),
)


def tarjeta_credito(numero: str) -> bool:
    """Luhn + prefijo de emisor y largo coherentes con una red conocida."""
    digitos = re.sub(r"\D", "", numero)
    return luhn(digitos) and any(len(digitos) in largos and digitos.startswith(pref) for pref, largos in _REDES_TARJETA)


def ipv4_valido(direccion: str) -> bool:
    partes = direccion.split(".")
    return len(partes) == 4 and all(p.isdigit() and 0 <= int(p) <= 255 for p in partes)


VALIDATORS = {"rut_cl_modulo11": rut_cl_modulo11, "luhn": luhn, "tarjeta_credito": tarjeta_credito, "ipv4_valido": ipv4_valido}
CONFIDENCES = ("baja", "media", "alta")
MAX_HITS_PER_TEXT = 1000


@dataclass(frozen=True)
class PatternSpec:
    pii_type: str
    regex: "re.Pattern[str]"
    validator: Optional[str]
    confidence: str
    context_keywords: tuple[str, ...] = ()


@dataclass(frozen=True)
class KeywordSpec:
    keyword: str
    pii_type: str
    confidence: str


@dataclass(frozen=True)
class Hit:
    pii_type: str
    confidence: str
    validated: bool
    line: int = 0


@dataclass
class Registry:
    patterns: list[PatternSpec] = field(default_factory=list)
    keywords: list[KeywordSpec] = field(default_factory=list)
    allowlist: dict[str, list["re.Pattern[str]"]] = field(default_factory=dict)
    problems: list[str] = field(default_factory=list)

    @property
    def empty(self) -> bool:
        return not self.patterns and not self.keywords


def _fold(text: str) -> str:
    return "".join(c for c in unicodedata.normalize("NFD", text.lower()) if unicodedata.category(c) != "Mn")


def load_registry(section) -> Registry:
    """Construye el registro desde `reference.PII`; lo inválido se descarta y se informa en `problems`."""
    reg = Registry()
    if not isinstance(section, dict):
        return reg
    for ptype, spec in (section.get("patterns") or {}).items():
        try:
            if not isinstance(spec, dict) or not spec.get("regex"):
                raise ValueError("falta regex")
            validator = spec.get("validator")
            if validator is not None and validator not in VALIDATORS:
                raise ValueError(f"validador desconocido {validator!r}")
            conf = spec.get("confidence", "baja")
            if conf not in CONFIDENCES:
                raise ValueError(f"confidence {conf!r} inválida")
            reg.patterns.append(PatternSpec(
                ptype, re.compile(spec["regex"]), validator, conf,
                tuple(_fold(k) for k in spec.get("context_keywords") or [])))
        except (ValueError, re.error, TypeError) as e:
            reg.problems.append(f"patrón {ptype}: {e}")
    for kw in section.get("field_keywords") or []:
        if isinstance(kw, dict) and kw.get("keyword") and kw.get("pii_type") and kw.get("confidence", "baja") in CONFIDENCES:
            reg.keywords.append(KeywordSpec(_fold(str(kw["keyword"])), kw["pii_type"], kw.get("confidence", "baja")))
        else:
            reg.problems.append(f"field_keywords: entrada inválida {kw!r}"[:80])
    for ptype, pats in (section.get("allowlist") or {}).items():
        for p in pats or []:
            try:
                reg.allowlist.setdefault(ptype, []).append(re.compile(p))
            except re.error as e:
                reg.problems.append(f"allowlist {ptype}: {e}")
    return reg


def _allowed(value: str, ptype: str, reg: Registry) -> bool:
    return any(p.match(value) for p in reg.allowlist.get(ptype, []))


def detect(text: str, reg: Registry, context: str = "", line: int = 0) -> list[Hit]:
    """Coincidencias de patrón en `text`. `context` (p. ej. nombre de columna) sólo sirve a context_keywords."""
    hits: list[Hit] = []
    base = _fold(f"{text} {context}")
    for spec in reg.patterns:
        if spec.context_keywords and not any(k in base for k in spec.context_keywords):
            continue
        for m in spec.regex.finditer(text):
            value = m.group(0)
            if _allowed(value, spec.pii_type, reg):
                continue
            if spec.validator:
                if not VALIDATORS[spec.validator](value):
                    continue
                hits.append(Hit(spec.pii_type, "alta", True, line))
            else:
                hits.append(Hit(spec.pii_type, spec.confidence, False, line))
            if len(hits) >= MAX_HITS_PER_TEXT:
                return hits
    return hits


def detect_lines(text: str, reg: Registry) -> list[Hit]:
    out: list[Hit] = []
    for n, line in enumerate(text.splitlines(), 1):
        out.extend(detect(line, reg, line=n))
        if len(out) >= MAX_HITS_PER_TEXT:
            break
    return out


def keyword_for(field_name: str, reg: Registry) -> Optional[KeywordSpec]:
    """Primera palabra clave contenida en el nombre del campo (no mira el valor)."""
    folded = _fold(field_name.replace("-", "_").replace(" ", "_"))
    for kw in reg.keywords:
        if kw.keyword in folded:
            return kw
    return None


def summarize(hits: list[Hit]) -> dict[str, dict]:
    """Por tipo: cuántas coincidencias, si alguna validó y primeras líneas (para localizador)."""
    out: dict[str, dict] = {}
    for h in hits:
        d = out.setdefault(h.pii_type, {"count": 0, "validated": False, "lines": []})
        d["count"] += 1
        d["validated"] = d["validated"] or h.validated
        if h.line and len(d["lines"]) < 5 and h.line not in d["lines"]:
            d["lines"].append(h.line)
    return out
