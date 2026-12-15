"""Pruebas de caja negra del servidor incluido en la imagen 1.0."""
import argparse
import asyncio
from collections import Counter
from contextlib import closing
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import sqlite3
from uuid import UUID

from mcp import Client, StdioServerParameters

from verificador_mcp.registry import TOOL_BY_CHECK
from verificador_mcp.reporting import read_report

INPUT = Path("/lab")
OUTPUT = Path("/resultados")
OPTIONS = dict(target_id="aplicacion-ejemplo", scope_id="scope1",
               reference_set_id="controles-v1", evidence_set_id="ens-release-12")
PROJECT = "analyze_project_compliance"
RULES = {
    "M01": "M01.UNCLASSIFIED_FIELD",
    "M02": "M02.CANARY_LEAK",
    "M03": "M03.PRODUCTION_COPY_UNAUTHORIZED",
    "M04": "M04.FAST_HASH",
    "M05": "M05.CROSS_TENANT_ACCESS",
    "M06": "M06.DELETED_DATA_RESTORED",
    "M07": "M07.PORTABILITY_INCOMPLETE",
    "M08": "M08.CONSENT_ORDERING",
    "M09": "M09.ACCESSIBLE_RESIDUAL",
    "M10": "M10.REDIRECT_TO_FOREIGN_DESTINATION",
    "M11": "M11.KEY_ROTATION_FAILED",
    "M12": "M12.FINDING_RETEST_UNLINKED",
}
SCENARIOS = {"base": "inconclusive", "canario": "fail", "defectos": "fail", "ausente": "inconclusive"}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def snapshot():
    return {path.relative_to(INPUT).as_posix(): sha256(path.read_bytes()).hexdigest()
            for path in sorted(INPUT.rglob("*")) if path.is_file()}


def preflight():
    require(os.geteuid() != 0 and Path("/tmp/ready").exists(), "Usuario o arranque incorrecto")
    require({interface.name for interface in Path("/sys/class/net").iterdir()} == {"lo"}, "Red habilitada")
    for directory, readonly in [(INPUT, True), (OUTPUT, False), (Path("/"), True)]:
        require(bool(os.statvfs(directory).f_flag & os.ST_RDONLY) == readonly, f"Montaje incorrecto {directory}")
    require(set(TOOL_BY_CHECK) == set(RULES), "Registro M01-M12 incompleto")
    files = snapshot()
    def subset(name):
        return {key.split("/", 1)[1]: value for key, value in files.items() if key.startswith(name + "/")}
    base, changed = subset("base"), subset("canario")
    require(base.keys() == changed.keys() and [key for key in base if base[key] != changed[key]] ==
            ["test-evidence/ens-release-12/logs/app.log"], "Par de canarios alterado")
    return files


async def invoke(client, name):
    response = await client.call_tool(name, OPTIONS.copy())
    require(not response.is_error and isinstance(response.structured_content, dict), f"Respuesta inválida {name}")
    return response.structured_content


def persisted(identifier):
    result = read_report(OUTPUT, identifier, target=OPTIONS["target_id"], scopes=["scope1"], checks=list(RULES))
    require(result["legal_conclusion"] == "not_determined", "Conclusión legal automática")
    return result


def cases_for(identifier, module, state):
    result = persisted(identifier)
    require(result["check_id"] == module and result["execution_status"] == "completed"
            and result["technical_result"] == state, f"{module} ejecución o informe incoherente")
    directory = OUTPUT / identifier
    index = json.loads((directory / "files.sha256.json").read_bytes())
    require({"cases.json", "context.json", "report.md"} <= index.keys(), f"{module} informe incompleto")
    cases = json.loads((directory / "cases.json").read_bytes())
    require(len(cases) == result["coverage"]["planned"], f"{module} cobertura incorrecta")
    return cases


def signature(cases):
    return sorted((case["rule_id"], case["status"], case["origin"]) for case in cases)


def validate(record, replies, project):
    scenario = record["scenario"]
    require(project == persisted(project["report_id"]), "Agregado distinto del persistido")
    require(project["automatic_closure"] is False and project["decision"] == "blocked", "Cierre indebido")
    require(project["technical_result"] == SCENARIOS[scenario], "Estado agregado inesperado")
    require(set(project["modules"]) == set(project["reports"]) == set(RULES), "Faltan módulos")
    require("PII_CRITERIA_INCOMPLETE" in project["blockers"], "Faltan bloqueos por evidencia incompleta")
    if scenario == "base":
        require("DATABASE_SCHEMA_MISSING" in project["blockers"], "Esquema ausente ignorado")
    counts = Counter()
    signatures = {}
    for module, rule in RULES.items():
        reply = replies[module]
        state = reply["technical_result"]
        require(state == project["modules"][module], f"{module} difiere del agregado")
        direct = cases_for(reply["report_id"], module, state)
        linked = cases_for(project["reports"][module], module, state)
        signatures[module] = signature(direct)
        require(signatures[module] == signature(linked), f"{module} difieren los casos")
        counts.update(case["status"] for case in linked)
        if scenario == "ausente":
            require(state in {"inconclusive", "review_required"} and not reply["evidence_sufficient"],
                    f"{module} decisión sin evidencia")
        elif scenario == "defectos" or (scenario == "canario" and module == "M02"):
            expected = "review_required" if module == "M01" else "failed"
            require(state == ("fail" if expected == "failed" else expected), f"{module} defecto omitido")
            require(any(case["rule_id"] == rule and case["status"] == expected for case in direct),
                    f"{module} regla esperada ausente")
            require(any(row["rule_id"] == rule and row["status"] == expected and row["action"].strip()
                        for row in project["findings"]), f"{module} falta acción en agregado")
            if module == "M01":
                for token in ("schema.sql", "birthdate"):
                    require(any(case["rule_id"] == rule and token in (case.get("observed") or "")
                                for case in direct), f"M01 omisión de {token}")
        else:
            require(state == "pass" and direct, f"{module} control favorable incorrecto")
            if module == "M02":
                require(any(case["rule_id"] == rule and case["status"] == "passed" for case in direct),
                        "Canario sin comprobar")
    require(counts == Counter(project["cases_by_status"]) and
            project["total_findings"] == counts.total() - counts["passed"], "Recuento agregado incorrecto")
    return signatures


def observe_sqlite(scenario):
    evidence = INPUT / scenario / "test-evidence/ens-release-12"
    defective = scenario == "defectos"
    with closing(sqlite3.connect(":memory:")) as live, closing(sqlite3.connect(":memory:")) as restored:
        live.execute("CREATE TABLE subjects (id INTEGER PRIMARY KEY, name TEXT, email TEXT)")
        live.executemany("INSERT INTO subjects VALUES (?, ?, ?)",
                         [(1, "Uno", "uno@example.test"), (2, "Dos", "dos@example.test")])
        live.commit()
        live.backup(restored)
        query = "SELECT name FROM subjects WHERE id=1" if defective else "SELECT name,email FROM subjects WHERE id=1"
        export = live.execute(query)
        require(export.fetchone() is not None, "Exportación vacía")
        fields = [column[0] for column in export.description]
        erase = "DELETE FROM subjects WHERE id=1"
        if not defective:
            live.execute(erase)
            live.execute(erase)
            restored.execute(erase)
        lookup = "SELECT email FROM subjects WHERE id=1"
        residual = live.execute(lookup).fetchone() is not None
        suppressed = restored.execute(lookup).fetchone() is None
        intact = live.execute("SELECT email FROM subjects WHERE id=2").fetchone() == ("dos@example.test",)
        if defective:
            restored.execute(erase)
        require(intact and restored.execute(lookup).fetchone() is None, "Control de restauración incorrecto")

    def observation(file, kind):
        data = json.loads((evidence / file).read_bytes())
        return next(case["observations"] for case in data["cases"] if case["kind"] == kind)

    require(observation("rights-cases.json", "portability")["exported_fields"] == fields, "M07 exportación distinta")
    require(observation("backup-cases.json", "restore_test")["suppressions_applied_before_open"] == suppressed,
            "M06 orden de restauración distinto")
    require(observation("erasure-cases.json", "copy_state")["residual_accessible"] == residual and
            observation("erasure-cases.json", "control_subject")["control_intact"] == intact, "M09 residuo distinto")
    return dict(fields=fields, residual=residual, control_intact=intact, suppressed_before_open=suppressed)


async def exercise(record):
    if record["scenario"] != "ausente":
        record["sqlite"] = observe_sqlite(record["scenario"])
    profile = INPUT / record["scenario"] / "target.toml"
    params = StdioServerParameters(command="/usr/local/bin/verificador-mcp",
                                   args=["--profile", str(profile)], env=dict(os.environ))
    async with Client(params) as client:
        names = {tool.name for tool in (await client.list_tools()).tools}
        require((set(TOOL_BY_CHECK.values()) | {PROJECT}) <= names, "Faltan herramientas MCP")
        replies = {module: await invoke(client, name) for module, name in TOOL_BY_CHECK.items()}
        project = await invoke(client, PROJECT)
    record.update(individual={module: reply["report_id"] for module, reply in replies.items()},
                  project_id=project["report_id"], aggregate=project["reports"], modules=project["modules"],
                  technical_result=project["technical_result"], blockers=project["blockers"],
                  cases_by_status=project["cases_by_status"])
    signatures = validate(record, replies, project)
    stable = [signatures, project["modules"], project["technical_result"], project["blockers"]]
    record["signature"] = sha256(json.dumps(stable, sort_keys=True).encode()).hexdigest()
    return signatures


async def campaign(summary):
    first = {}
    for iteration in range(1, 4):
        baseline = {}
        for scenario in SCENARIOS:
            record = dict(scenario=scenario, iteration=iteration, status="failed")
            summary["runs"].append(record)
            try:
                async with asyncio.timeout(240):
                    signatures = await exercise(record)
                if scenario == "base":
                    baseline = signatures
                if scenario == "canario":
                    require(all(baseline.get(module) == signatures[module] for module in RULES if module != "M02"),
                            "Cambios colaterales fuera de M02")
                require(first.setdefault(scenario, record["signature"]) == record["signature"], "Resultado inestable")
                record["status"] = "passed"
            except Exception as error:
                record["error"] = str(error)[:500] or type(error).__name__
            print(iteration, scenario, record["status"], record.get("error", ""), flush=True)
    require(all(record["status"] == "passed" for record in summary["runs"]), "Hay escenarios fallidos")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--image-id", required=True)
    parser.add_argument("--run-id", required=True, type=UUID)
    args = parser.parse_args()
    require(re.fullmatch("sha256:[0-9a-f]{64}", args.image_id), "ID de imagen inválido")
    summary = dict(version="1.0", image_id=args.image_id, run_id=str(args.run_id),
                   status="failed", runs=[], rules=RULES)
    path = OUTPUT / f"resumen-{args.run_id}.json"
    try:
        summary["fixtures"] = preflight()
        asyncio.run(campaign(summary))
        require(snapshot() == summary["fixtures"], "Entradas modificadas")
        summary["status"] = "passed"
    except Exception as error:
        summary["error"] = str(error)[:500]
    with path.open("x", encoding="utf8") as stream:
        json.dump(summary, stream, ensure_ascii=False, indent=2)
    print(path, summary["status"], summary.get("error", ""))
    return int(summary["status"] != "passed")


if __name__ == "__main__":
    raise SystemExit(main())
