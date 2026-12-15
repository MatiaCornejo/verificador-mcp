"""La normativa guardada no cambia y los criterios del operador cubren las categorías sensibles del art. 2 g)."""
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
NORMA = ROOT / "docs" / "normativa"
HASHES = {
    "ley-19628-version-2026-12-01.xml": "3e3d2f5fd5bb2f75f5b70d1916cd34357ce28e9469434c1162a3c01d0dbda000",
    "ley-19628-version-2026-12-01.txt": "df08b3eb994a64424b581a9e296705d2beef40872041da820232b7d97bce2e4e",
    "ley-21719-texto-modificatorio.xml": "4b60e4c81b043b7f74f744c711ea9a382be2f38db6732ab6b8a0728a5c64480c",
}
# fragmento literal del art. 2 g) -> tipos de PII del baseline que lo cubren (mapeo del operador)
CATEGORIAS = {
    "origen étnico o racial": {"SENSITIVE_ETHNIC"},
    "afiliación política, sindical o gremial": {"SENSITIVE_POLITICAL", "SENSITIVE_UNION"},
    "situación socioeconómica": {"SENSITIVE_SOCIOECONOMIC"},
    "convicciones ideológicas o filosóficas": {"SENSITIVE_IDEOLOGY"},
    "creencias religiosas": {"SENSITIVE_RELIGION"},
    "datos relativos a la salud": {"SENSITIVE_HEALTH"},
    "perfil biológico humano": {"SENSITIVE_BIOLOGICAL_PROFILE"},
    "datos biométricos": {"SENSITIVE_BIOMETRIC"},
    "orientación sexual": {"SENSITIVE_SEXUAL_ORIENTATION"},
    "identidad de género": {"SENSITIVE_GENDER"},
}


def test_normativa_files_unchanged():
    for name, digest in HASHES.items():
        assert hashlib.sha256((NORMA / name).read_bytes()).hexdigest() == digest, name


def test_baseline_covers_sensitive_categories_of_art_2_g():
    texto = (NORMA / "ley-19628-version-2026-12-01.txt").read_text()
    art_g = texto[texto.index("g) Datos personales sensibles"):][:900]
    keywords = json.loads((ROOT / "templates" / "org-baseline.json").read_text())["PII"]["field_keywords"]
    tipos = {k["pii_type"] for k in keywords}
    for fragmento, esperados in CATEGORIAS.items():
        assert fragmento in art_g, f"el art. 2 g) ya no menciona: {fragmento}"
        assert esperados & tipos, f"el baseline no tiene palabras clave para: {fragmento}"
