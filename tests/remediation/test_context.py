"""Contexto. Todas las observaciones son sintéticas y locales."""
import asyncio
import json
import shutil
import sys
from pathlib import Path

import pytest
from mcp import Client, StdioServerParameters

from helpers import make_target, write
from verificador_mcp.checks.base import SKIP_DIRS
from verificador_mcp.contracts import CaseStatus
from verificador_mcp.remediation.repository import read_source
from verificador_mcp.remediation.technology import from_report
from verificador_mcp.remediation.variants import changes, test_outline as outline
from verificador_mcp.remediation.workflow import compare
from verificador_mcp.repo_digest import tree_digest
from verificador_mcp.runner import run_check

RULE = "M04.FAST_HASH"
PY = "import django\nclass Account:\n    def save(self, password):\n        return hashlib.sha256(password.encode()).digest()\n"
TS = "const stored = crypto.createHash('sha256').update(password).digest('hex');"
MONO = {"api/users.py": PY, "api/requirements.txt": "Django==5.1.2\npytest\n",
        "frontend/package.json": {"dependencies":{"react":"18.1.0"}, "devDependencies":{"jest":"^29"}},
        "backend/package.json": {"dependencies":{"@nestjs/common":"^10.0.0"},"devDependencies":{"vitest":"1.0.0"}},
        "backend/src/a.ts": TS}


def make(tmp, files):
    profile, request = make_target(tmp, app=files)
    profile.remediation_enabled = True
    profile.remediation_versions = {"django":["5.1.2"]}
    return profile, request


def inspect(p, q, module="M04"):
    ref = {"artifact_digest":tree_digest(p.repository_root, SKIP_DIRS)["sha256"],"artifact_revision":"r1"}
    write(p.reference_root,"ref1.json",ref)
    result, _, _ = run_check(p,q,module)
    return read_source(p,q.target_id,q.scope_id,result.report_id)


def contexts(record):
    _, ctx, cases, _ = record
    return [from_report(ctx,c) for c in cases if c.rule_id == RULE and c.status == CaseStatus.failed]


@pytest.mark.parametrize("path,statement,language", [
    ("a.py",PY,"python"), ("a.php","$stored=md5($password);","php"),
    ("a.java",'String password; MessageDigest.getInstance("SHA1");',"java"),
    ("a.kt",'val password = MessageDigest.getInstance("MD5")',"kotlin"),
    ("a.ts",TS,"typescript"), ("a.js",TS,"javascript"), ("a.go","stored := sha256.Sum256(password)","go"),
    ("a.rb","Digest::SHA1.hexdigest(password)","ruby"), ("a.rs","let stored = Sha256::digest(password);","rust"),
    ("a.cs","var password = MD5.Create();","csharp"), ("a.swift","SHA256.hash(data: password)","swift"),
    ("a.dart","final stored = md5(password);","dart"),
])
def test_language_for_static_case(tmp_path, path, statement, language):
    record = inspect(*make(tmp_path,{path:statement}))
    tech, = contexts(record)
    assert (tech.file,tech.language,tech.level) == (path,language,"L2")
    assert changes(record[3][RULE],tech,None)[0] == language
    assert changes(record[3][RULE],tech,"unrelated")[0] is None


def test_monorepo_frozen_context(tmp_path):
    p, q = make(tmp_path,MONO)
    record = inspect(p,q)
    by = {t.component:t for t in contexts(record)}
    assert set(by) == {"api","backend"}
    a,b = by["api"],by["backend"]
    assert (a.framework,a.framework_version,a.symbol,a.line,a.level,a.test_runner) == (
        "django","5.1.2","Account.save",4,"L5","pytest")
    assert (b.framework,b.framework_version,b.test_runner,b.level) == ("nestjs",None,"vitest","L3")
    assert "react" not in b.model_dump_json()
    assert "password.encode" not in json.dumps(record[1]["technology_by_case"])
    write(p.repository_root,"api/requirements.txt","Flask==3.0.0")
    frozen = read_source(p,q.target_id,q.scope_id,record[0].report_id)
    assert contexts(frozen) == contexts(record)
    rows, _ = compare(record,inspect(p,q),None)
    assert any(r.reason=="TECHNOLOGY_CHANGED" for r in rows)


@pytest.mark.parametrize("doc,warning", [
    ("not json","MANIFEST_UNAVAILABLE"),
    ({"dependencies":{"express":"4.0.0","react":"18.0.0"}},"AMBIGUOUS_FRAMEWORK"),
    ({"devDependencies":{"jest":"1","vitest":"1"}},"AMBIGUOUS_TEST_RUNNER"),
])
def test_ambiguous_nested_manifest(tmp_path,doc,warning):
    data={"package.json":{"dependencies":{"express":"4.0.0"}},"app/package.json":doc,"app/a.ts":TS}
    tech, = contexts(inspect(*make(tmp_path,data)))
    assert tech.framework is None and tech.test_runner is None
    assert warning in tech.warnings


@pytest.mark.parametrize("version",["==4.0.0",">=5.0", ""])
def test_version_policy_downgrades(tmp_path,version):
    data={"a.py":PY, "requirements.txt":"django"+version}
    record=inspect(*make(tmp_path,data))
    tech, = contexts(record)
    assert tech.level=="L2" and tech.version_status=="not_approved"
    assert changes(record[3][RULE],tech,"django")[0] is None


def test_line_move_is_not_closure(tmp_path):
    p,q=make(tmp_path,MONO)
    a=inspect(p,q)
    write(p.repository_root,"api/users.py","\n\n"+PY)
    b=inspect(p,q)
    assert any(r.state=="persists" for r in compare(a,b,None)[0])
    write(p.repository_root,"api/users.py","")
    c=inspect(p,q)
    assert any(r.reason=="COVERAGE_LOSS" for r in compare(a,c,None)[0])


@pytest.mark.parametrize("runner",["pytest","vitest","jest","mocha","phpunit","junit","flutter_test"])
def test_templates_without_execution(runner):
    body=outline(runner,["good","bad","missing"],RULE)
    assert all(t in body for t in [RULE,"good","bad","missing"])
    if runner=="pytest":
        compile(body,"outline","exec")
    assert outline("unknown",[],RULE) is None


def test_monorepo_stdio(tmp_path):
    root=Path(__file__).resolve().parents[2]
    run=tmp_path/"demo"
    shutil.copytree(root/"examples/contexto",run)
    params=StdioServerParameters(command="/usr/local/bin/verificador-mcp", env={"PYTHONPATH": str(Path(__file__).resolve().parents[2]/"src")},args=["--profile",str(run/"target.toml")])

    async def go():
        async with Client(params) as client:
            async def call(name,**kwargs):
                result=await client.call_tool(name,dict(target_id="contexto-demo",scope_id="demo",**kwargs))
                assert not result.is_error,result.content
                return result.structured_content
            a=await call("validate_password_storage",reference_set_id="demo")
            rid=a["report_id"]
            plan=await call("generate_remediation_plan",report_ids=[rid])
            selected={t["component"]:t for t in plan["tasks"] if t["rule_id"]==RULE}
            assert set(selected)=={"api","backend"}
            for component,runner in [("api","pytest"),("backend","vitest")]:
                args=dict(report_id=rid,item_id=selected[component]["item_id"])
                before=await call("get_remediation",**args)
                detail=await call("suggest_code_changes",**args)
                tests=await call("generate_remediation_tests",**args,format="native_outline")
                assert detail["technology"]==before["items"][0]["technology"]==tests["technology"]
                assert tests["runner"]==runner and tests["outline"]
                assert detail["technology"]["component"]==component
                assert detail["level"]=="contextual"
    asyncio.run(go())



@pytest.mark.parametrize("module,rule,body",[
    ("M02","M02.PERSONAL_DATA_IN_LOG_CALL","def handle(password):\n    logger.info(password)\n"),
    ("M05","M05.NO_SECURITY_DECLARED","from fastapi import FastAPI\napp = FastAPI()\n@app.get('/account')\ndef account():\n    return {}\n"),
    ("M11","M11.EMBEDDED_SECRET","def config():\n    token = 'syntheticOnlyMarkerA91b32'\n")
])
def test_other_modules(tmp_path,module,rule,body):
    p,q=make(tmp_path,{"svc/x.py":body,"svc/requirements.txt":"fastapi\npytest\n"})
    _,ctx,cases,rules=inspect(p,q,module)
    c=next(c for c in cases if c.rule_id==rule and c.status!=CaseStatus.passed)
    assert "syntheticOnlyMarker" not in json.dumps(ctx)
    tech=from_report(ctx,c)
    assert tech.component=="svc" and tech.file=="svc/x.py"
    assert changes(rules[c.rule_id],tech,None)[0]=="python"


@pytest.mark.parametrize("manifest,file,body,framework,runner",[
    (("composer.json",{"require":{"laravel/framework":"10.0.1"},"require-dev":{"phpunit/phpunit":"^10"}}),
     "Account.php","$stored = md5($password);","laravel","phpunit"),
    (("pom.xml","<project><dependencies><dependency><groupId>org.springframework</groupId><artifactId>spring-web</artifactId><version>6.1.1</version></dependency><dependency><groupId>junit</groupId><artifactId>junit</artifactId><scope>test</scope></dependency></dependencies></project>"),
     "User.java",'String password; MessageDigest.getInstance("MD5");',"spring","junit"),
    (("pubspec.yaml","dependencies:\n  flutter:\n    sdk: flutter\ndev_dependencies:\n  flutter_test:\n    sdk: flutter\n"),
     "user.dart","final x = md5(password);","flutter","flutter_test"),
    (("pyproject.toml",'[project]\ndependencies=["Flask==3.1.1"]\n[tool.pytest.ini_options]\n'),
     "app.py",PY,"flask","pytest")
])
def test_manifests(tmp_path,manifest,file,body,framework,runner):
    p,q=make(tmp_path,{manifest[0]:manifest[1],file:body})
    tech,=contexts(inspect(p,q))
    assert tech.framework==framework and tech.test_runner==runner


def test_level4_and_historical_result(tmp_path):
    data={"x.py":PY.replace("import django",""),"requirements.txt":"Django==5.1.2"}
    p,q=make(tmp_path,data)
    record=inspect(p,q)
    assert contexts(record)[0].level=="L4"
    c=next(c for c in record[2] if c.rule_id==RULE)
    assert from_report({},c).level=="L0"
    assert from_report({},c.model_copy(update={"surface":"mobile"})).level=="L1"
    assert from_report(record[1],c,True).language is None

