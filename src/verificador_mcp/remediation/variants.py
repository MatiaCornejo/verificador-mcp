"""Guías condicionales por capacidad y señales de cada componente."""
from __future__ import annotations

import json

LANGUAGE_STEPS = {
    "python":"En Python, concentrar alta y verificación en un adaptador de credenciales y revisar todos sus llamadores.",
    "java":"En Java, inyectar un único servicio de credenciales en las rutas de alta y recuperación.",
    "kotlin":"En Kotlin, aislar la derivación en el servicio de identidad y verificar también las tareas suspendidas.",
    "javascript":"En JavaScript, delegar la derivación asíncrona al servicio de autenticación y esperar su resultado antes de persistir.",
    "typescript":"En TypeScript, separar los tipos de contraseña de entrada y credencial derivada y restringir el repositorio al segundo.",
    "php":"En PHP, centralizar la escritura, verificación y actualización del formato en un servicio de credenciales.",
    "go":"En Go, encapsular la derivación y comparación en una interfaz y propagar errores antes de confirmar la escritura.",
    "ruby":"En Ruby, revisar el modelo y sus callbacks para evitar rutas paralelas de escritura o doble derivación.",
    "rust":"En Rust, separar mediante tipos el secreto de entrada y el formato derivado, sin registrar sus valores.",
    "swift":"En Swift, confirmar si la autenticación corresponde al servidor y retirar verificadores de contraseña persistentes del cliente cuando proceda.",
    "dart":"En Dart, revisar el servicio de identidad y evitar guardar un verificador local si la autenticación es remota.",
    "csharp":"En C#, centralizar la gestión de credenciales en el servicio de identidad registrado y probar migración de formatos.",
}
FRAMEWORK_STEPS = {
    "django":"Si la ruta usa usuarios Django, usar set_password y check_password del modelo, revisar PASSWORD_HASHERS y las altas que escriben directamente.",
    "flask":"Si el flujo pertenece a Flask, centralizar la gestión de credenciales detrás del servicio de autenticación y probar los registros desde cada blueprint.",
    "fastapi":"Si es una ruta FastAPI, inyectar el servicio de identidad como dependencia y excluir la credencial del esquema de respuesta.",
    "laravel":"Si la ruta pertenece a Laravel, revisar el servicio Hash y los casts del modelo para evitar escritura directa o doble derivación.",
    "symfony":"Si es Symfony, comprobar la configuración del hasher por clase de usuario y delegar la operación al servicio de contraseñas.",
    "express":"En Express, comprobar si los controladores de alta y cambio llaman al mismo servicio antes de guardar el usuario.",
    "nestjs":"En NestJS, usar un proveedor del módulo de identidad e inyectarlo en los servicios que crean y actualizan usuarios.",
    "spring":"Si existe Spring Security, centralizar el codificador en el proveedor de identidad y comprobar que todas las rutas usen la misma configuración.",
    "ktor":"En Ktor, revisar el proveedor de autenticación y compartir su servicio de credenciales con los endpoints de alta.",
    "gin":"En Gin, separar el binding de entrada del modelo persistente y compartir la derivación entre handlers.",
    "rails":"En Rails, comprobar validaciones y escrituras directas que eluden los callbacks de credenciales del modelo.",
    "actix":"En Actix, entregar el servicio de identidad a cada handler por el estado de aplicación.",
    "aspnet":"En ASP.NET, comprobar el proveedor de identidad registrado y los controladores que escriben sin pasar por él.",
    "react":"En React, verificar que el formulario delegue la autenticación en el servidor y no persista verificadores en el navegador.",
    "nextjs":"En Next.js, revisar la separación entre el componente cliente y la operación de identidad en el servidor.",
    "flutter":"En Flutter, verificar almacenamiento local, trazas y estado del widget antes de atribuir el control al servidor.",
}
CAPABILITIES = {
    "M01":"inventory","M02":"observability","M03":"test_data","M04":"credentials",
    "M05":"authorization","M06":"recovery","M07":"rights","M08":"consent",
    "M09":"erasure","M10":"destinations","M11":"cryptography","M12":"evidence",
}
# Casos con un punto de intervención conocido. No convertir un fallo documental en un parche.
CODE_STEPS = {
    "M02.PERSONAL_DATA_IN_LOG_CALL":"Revisar los argumentos del logger en la línea observada. Pasar únicamente campos permitidos y repetir contra un destino sintético.",
    "M05.NO_SECURITY_DECLARED":"Contrastar la declaración de la ruta con los controles efectivos del servidor y añadir una prueba de usuario autorizado y otra de acceso denegado.",
    "M11.EMBEDDED_SECRET":"Retirar el literal de la línea observada, inyectar una referencia gestionada y coordinar rotación sin exponer el valor.",
}


def changes(rule, tech, requested):
    """Devuelve adaptador, pasos sugeridos y límites sin consultar el estado actual del disco."""
    notes = list(tech.warnings)
    lang = tech.language
    fw = tech.framework if tech.level in ("L3","L4","L5") else None
    if requested is not None and requested not in (lang,fw):
        return None, [], notes + ["STACK_NOT_EVIDENCED"]
    if not lang or not tech.file or not tech.line:
        return None, [], notes
    if rule.rule_id in CODE_STEPS:
        return lang, [CODE_STEPS[rule.rule_id]], notes
    if rule.rule_id not in {"M04.FAST_HASH","M04.REVERSIBLE_PASSWORD","M04.PARAMETERS_BELOW_BASELINE"}:
        return None, [], notes + ["NO_RULE_VARIANT"]
    if lang not in LANGUAGE_STEPS:
        return None, [], notes + ["NO_LANGUAGE_VARIANT"]
    steps = [LANGUAGE_STEPS[lang]]
    if fw in FRAMEWORK_STEPS:
        steps.append(FRAMEWORK_STEPS[fw])
        if tech.version_status == "approved_pin":
            steps.append(f"Repetir el ensayo con {fw} {tech.framework_version}, fijado y admitido por el perfil. Confirmar la versión del despliegue.")
    return lang, steps, notes


def test_outline(runner, refs, rule):
    """Plantillas. Las dependencias del proyecto y los oráculos deben proveerse por separado."""
    if runner == "pytest":
        return ("import pytest\n\n@pytest.mark.parametrize('test_ref', " + repr(refs) +
                ")\ndef test_remediation(test_ref, run_synthetic_case, expected_case):\n"
                "    actual = run_synthetic_case(test_ref)\n"
                "    assert actual.rule_id == " + repr(rule) + "\n"
                "    assert actual.status == expected_case(test_ref)\n")
    ids = json.dumps(refs)
    rid = json.dumps(rule)
    if runner in {"jest","vitest","mocha"}:
        header = {"jest":"import {it} from '@jest/globals';", "vitest":"import {it} from 'vitest';",
                  "mocha":"import {it} from 'mocha';"}[runner]
        return (header + "\nimport assert from 'node:assert/strict';\n"
                "import {runSyntheticCase, expectedCase} from './rem-fixtures.js';\n"
                "for (const id of " + ids + ") {\n  it(id, async () => {\n"
                "    const result = await runSyntheticCase(id);\n"
                "    assert.equal(result.rule_id, " + rid + ");\n"
                "    assert.equal(result.status, expectedCase(id));\n  });\n}\n")
    if runner == "phpunit":
        return ("<?php\nfinal class RemTest extends \\PHPUnit\\Framework\\TestCase {\n"
                "  public function testCases(): void {\n    foreach (" + ids + " as $id) {\n"
                "      $r = runSyntheticCase($id);\n      self::assertSame(" + rid + ", $r['rule_id']);\n"
                "      self::assertSame(expectedCase($id), $r['status']);\n    }\n  }\n}\n")
    if runner == "junit":
        return ("// Fragmento para una clase de prueba con fixtures y aserciones importados.\n"
                "@Test public void remCases() {\n  for (String id : new String[]{" + ids[1:-1] + "}) {\n"
                "    var actual = runSyntheticCase(id);\n    assertEquals(" + rid + ", actual.ruleId);\n"
                "    assertEquals(expectedCase(id), actual.status);\n  }\n}\n")
    if runner == "flutter_test":
        return ("import 'package:flutter_test/flutter_test.dart';\nimport 'rem_fixtures.dart';\n"
                "void main() {\n  for (final id in " + ids + ") {\n    test(id, () async {\n"
                "      final r = await runSyntheticCase(id);\n      expect(r.ruleId, " + rid + ");\n"
                "      expect(r.status, expectedCase(id));\n    });\n  }\n}\n")
    return None

