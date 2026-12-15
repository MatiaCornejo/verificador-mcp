"""Seguimiento local conservador de alias hacia llamadas de logging en Python."""
import ast
from .code.observations import is_test_path
from .pii import keyword_for


def alias_calls(ctx, registry, secrets):
    def sensitive(name):
        return name.lower() in secrets or bool(keyword_for(name, registry))

    def calls_sensitive_helper(expr):
        return any(isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                   and node.func.id in helpers for node in ast.walk(expr))

    def derived(expr, aliases):
        if calls_sensitive_helper(expr):
            return True
        for child in ast.walk(expr):
            if isinstance(child, ast.Name) and (child.id in aliases or sensitive(child.id)):
                return True
            if isinstance(child, ast.Attribute) and sensitive(child.attr):
                return True
            if isinstance(child, ast.Constant) and isinstance(child.value, str) and child.value.lower() in secrets:
                return True
            if isinstance(child, ast.Subscript) and isinstance(child.slice, ast.Constant) and sensitive(str(child.slice.value)):
                return True
        return False

    def visit(body, path, aliases):
        for stmt in body:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                yield from visit(stmt.body, path, set())
                continue
            if isinstance(stmt, (ast.Assign, ast.AnnAssign)) and stmt.value is not None:
                targets = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
                flagged = derived(stmt.value, aliases)
                for item in targets:
                    if isinstance(item, ast.Name):
                        (aliases.add if flagged else aliases.discard)(item.id)
            if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call):
                call = stmt.value
                fn = call.func
                if (isinstance(fn, ast.Attribute) and fn.attr in {"debug","info","warning","error","exception","critical","log"}
                        and (calls_sensitive_helper(call) or any(isinstance(node, ast.Name) and node.id in aliases for node in ast.walk(call)))):
                    yield f"{path}:{stmt.lineno}"
            for key in ("body", "orelse", "finalbody"):
                if isinstance(getattr(stmt, key, None), list):
                    branch = aliases.copy()
                    yield from visit(getattr(stmt, key), path, branch)
                    aliases.update(branch)

    for path, raw in ctx.repo_files({".py"}):
        if is_test_path(path) or b"log" not in raw.lower():
            continue
        try:
            tree = ast.parse(raw)
            helpers = set()
            for function in tree.body:
                if isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    if any(isinstance(node, ast.Return) and node.value is not None and derived(node.value, set())
                           for node in ast.walk(function)):
                        helpers.add(function.name)
            yield from visit(tree.body, path, set())
        except (SyntaxError, ValueError, RecursionError):
            ctx.incomplete_sources.add(path)
            ctx.limit(f"{path}: flujo de logging Python no analizable")

