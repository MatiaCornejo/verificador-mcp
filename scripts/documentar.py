"""Genera las fichas adicionales a partir de firmas del servidor y ejemplos revisados."""
import ast
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def render():
    source = ROOT / "src/verificador_mcp"
    catalog = json.loads((ROOT / "docs/mantenimiento/herramientas.json").read_bytes())
    generated = {}
    for filename in ["server.py", "project.py", "remediation/tools.py", "remediation/workflow.py"]:
        for node in ast.walk(ast.parse((source / filename).read_bytes())):
            if not isinstance(node, ast.FunctionDef) or node.name not in catalog:
                continue
            title, example, result, limit = catalog[node.name]
            arguments = node.args.args
            required = len(arguments) - len(node.args.defaults)
            names = [arg.arg for arg in arguments]
            if not set(names[:required]) <= example.keys() <= set(names):
                raise ValueError(node.name)
            table = "\n".join(f"| `{arg.arg}` | `{ast.unparse(arg.annotation).replace('|','/')} ` | {'sí' if index < required else 'no'} |"
                              for index, arg in enumerate(arguments))
            gate = "Requiere `remediation_enabled = true` en el perfil." if filename.startswith("remediation/") else ""
            generated[node.name] = f"""# {node.name} · {title}

{ast.get_docstring(node) or title} {gate}

| Parámetro | Tipo | Obligatorio |
|---|---|---|
{table}

## Ejemplo de argumentos

```json
{json.dumps(example, ensure_ascii=False, indent=2)}
```

## Resultado y decisión

{result}

{limit}

Si la herramienta no aparece, revisa el perfil y vuelve a conectar el cliente. Ante un rechazo verifica el objetivo, los identificadores, los permisos y las entradas. No sustituyas una observación ausente por un resultado favorable.

Implementación en `src/verificador_mcp/{filename}`.
"""
    if generated.keys() != catalog.keys():
        raise ValueError("Herramienta sin implementación")
    return generated


if __name__ == "__main__":
    for name, text in render().items():
        (ROOT / "docs/tools" / f"{name}.md").write_text(text, encoding="utf8", newline="\n")

