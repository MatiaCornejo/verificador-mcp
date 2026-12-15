> Documento de mantenimiento. Las cifras históricas se contrastan con la [campaña Linux](validacion/CAMPANA_LINUX.md).

# Contexto · Resultado del 13 de diciembre de 2026

Ejecución local en Windows con Python 3.13, pytest 9.1.1, MCP 2.3.0 y OpenSSL de Git para Windows. Comparación de identificadores y estados JUnit con la segunda entrega Remediación.

| Conjunto | Ejecutadas | Aprobadas | Fallidas |
|---|---:|---:|---:|
| integration | 78 | 78 | 0 |
| unit | 375 | 374 | 1 |
| validation | 481 | 481 | 0 |
| remediation | 204 | 204 | 0 |
| Total | 1138 | 1137 | 1 |

Los 1.102 identificadores anteriores mantienen su resultado. Pasaron las 36 pruebas añadidas en Contexto. No hubo omisiones ni errores de colección. La prueba test_symlink_escape_rejected sigue fallando porque Windows deniega la creación de enlaces simbólicos (WinError 1314). La simulación de resolución de una ruta externa no sustituye el ensayo real.

El ejemplo usa un cliente stdio. Se validaron doce respuestas de las dos demostraciones frente a los esquemas JSON publicados. Las pruebas de plantillas verifican su construcción y contenido. No se instalaron las aplicaciones de los doce lenguajes ni se ejecutaron las plantillas en sus respectivos frameworks. No se verificó Docker ni Linux.

## Pruebas nuevas aprobadas

- `tests.remediation.test_context.test_ambiguous_nested_manifest[doc1-AMBIGUOUS_FRAMEWORK]`
- `tests.remediation.test_context.test_ambiguous_nested_manifest[doc2-AMBIGUOUS_TEST_RUNNER]`
- `tests.remediation.test_context.test_ambiguous_nested_manifest[not json-MANIFEST_UNAVAILABLE]`
- `tests.remediation.test_context.test_language_for_static_case[a.cs-var password = MD5.Create();-csharp]`
- `tests.remediation.test_context.test_language_for_static_case[a.dart-final stored = md5(password);-dart]`
- `tests.remediation.test_context.test_language_for_static_case[a.go-stored := sha256.Sum256(password)-go]`
- `tests.remediation.test_context.test_language_for_static_case[a.java-String password; MessageDigest.getInstance("SHA1");-java]`
- `tests.remediation.test_context.test_language_for_static_case[a.js-const stored = crypto.createHash('sha256').update(password).digest('hex');-javascript]`
- `tests.remediation.test_context.test_language_for_static_case[a.kt-val password = MessageDigest.getInstance("MD5")-kotlin]`
- `tests.remediation.test_context.test_language_for_static_case[a.php-$stored=md5($password);-php]`
- `tests.remediation.test_context.test_language_for_static_case[a.py-import django\nclass Account:\n    def save(self, password):\n        return hashlib.sha256(password.encode()).digest()\n-python]`
- `tests.remediation.test_context.test_language_for_static_case[a.rb-Digest::SHA1.hexdigest(password)-ruby]`
- `tests.remediation.test_context.test_language_for_static_case[a.rs-let stored = Sha256::digest(password);-rust]`
- `tests.remediation.test_context.test_language_for_static_case[a.swift-SHA256.hash(data: password)-swift]`
- `tests.remediation.test_context.test_language_for_static_case[a.ts-const stored = crypto.createHash('sha256').update(password).digest('hex');-typescript]`
- `tests.remediation.test_context.test_level4_and_historical_result`
- `tests.remediation.test_context.test_line_move_is_not_closure`
- `tests.remediation.test_context.test_manifests[manifest0-Account.php-$stored = md5($password);-laravel-phpunit]`
- `tests.remediation.test_context.test_manifests[manifest1-User.java-String password; MessageDigest.getInstance("MD5");-spring-junit]`
- `tests.remediation.test_context.test_manifests[manifest2-user.dart-final x = md5(password);-flutter-flutter_test]`
- `tests.remediation.test_context.test_manifests[manifest3-app.py-import django\nclass Account:\n    def save(self, password):\n        return hashlib.sha256(password.encode()).digest()\n-flask-pytest]`
- `tests.remediation.test_context.test_monorepo_frozen_context`
- `tests.remediation.test_context.test_monorepo_stdio`
- `tests.remediation.test_context.test_other_modules[M02-M02.PERSONAL_DATA_IN_LOG_CALL-def handle(password):\n    logger.info(password)\n]`
- `tests.remediation.test_context.test_other_modules[M05-M05.NO_SECURITY_DECLARED-from fastapi import FastAPI\napp = FastAPI()\n@app.get('/account')\ndef account():\n    return {}\n]`
- `tests.remediation.test_context.test_other_modules[M11-M11.EMBEDDED_SECRET-def config():\n    token = 'syntheticOnlyMarkerA91b32'\n]`
- `tests.remediation.test_context.test_templates_without_execution[flutter_test]`
- `tests.remediation.test_context.test_templates_without_execution[jest]`
- `tests.remediation.test_context.test_templates_without_execution[junit]`
- `tests.remediation.test_context.test_templates_without_execution[mocha]`
- `tests.remediation.test_context.test_templates_without_execution[phpunit]`
- `tests.remediation.test_context.test_templates_without_execution[pytest]`
- `tests.remediation.test_context.test_templates_without_execution[vitest]`
- `tests.remediation.test_context.test_version_policy_downgrades[==4.0.0]`
- `tests.remediation.test_context.test_version_policy_downgrades[>=5.0]`
- `tests.remediation.test_context.test_version_policy_downgrades[]`

## Reproducción


[Guía técnica](contexto.md) · [Salida de la demostración](contexto-DEMO.json)
