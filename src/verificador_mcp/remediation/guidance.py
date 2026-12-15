"""Material editorial preliminar para reglas aún sin ficha curada."""
from .catalog import Guide

# Rol, contraste de prueba y precaución al revertir.
MODULES = {
    "M01": ("datos", "Comparar el mismo campo en dos operaciones con propietarios distintos.",
            "Versionar el inventario y conservar la trazabilidad del cambio."),
    "M02": ("observabilidad", "Repetir con un marcador sintético y un destino sin acceso.",
            "Mantener la redacción durante la reversión del colector."),
    "M03": ("datos", "Contrastar la procedencia con un conjunto de hash diferente.",
            "Aislar la muestra y conservar la evidencia de origen sin copiar datos reales."),
    "M04": ("backend", "Comprobar por separado alta, cambio y lectura de registros anteriores.",
            "Mantener lectura compatible sin reactivar la escritura anterior."),
    "M05": ("backend", "Contrastar una operación autorizada y otra denegada con efectos observables.",
            "Conservar el aislamiento entre organizaciones al volver a la política anterior."),
    "M06": ("operaciones", "Restaurar una muestra aislada y comparar marcadores y tiempo medido.",
            "Descartar el entorno temporal después de preservar los resultados."),
    "M07": ("privacidad", "Repetir la solicitud con el mismo folio y comprobar trazabilidad y destinatario.",
            "Conservar el historial y la fecha de recepción original."),
    "M08": ("privacidad", "Comparar el tratamiento con condición vigente y tras su revocación.",
            "Evitar reactivar decisiones vencidas al recuperar la versión anterior."),
    "M09": ("datos", "Comparar el conjunto afectado con otro que debe permanecer intacto.",
            "Ensayar en copias sintéticas. Una supresión real puede ser irreversible."),
    "M10": ("integraciones", "Comparar la ruta declarada y el destino final de un flujo sintético.",
            "Suspender el envío si no se puede acreditar el receptor."),
    "M11": ("seguridad", "Verificar el estado efectivo de la configuración con artefactos de ensayo.",
            "No reactivar credenciales revocadas ni registrar valores sensibles."),
    "M12": ("gobernanza", "Contrastar un expediente completo con otro de distinta revisión.",
            "Conservar el expediente previo y versionar la corrección y su responsable."),
}


def compose(rule, catalog):
    if rule.rule_id == catalog.pilot.rule_id:
        return catalog.pilot
    role, contrast, rollback = MODULES[rule.rule_id[:3]]
    inputs = list(rule.required_inputs) or ["Observación identificada del criterio"]
    action = catalog.actions[rule.rule_id]
    return Guide(
        rule_id=rule.rule_id, guide_version="1.0-draft", language="es", owner_role=role,
        default_priority="P2", effort="unknown", action="fix_control", summary=action,
        preconditions=["Validar revisión, aplicabilidad y procedencia de " + ", ".join(inputs)],
        steps=["Aislar la ocurrencia y comprobar el criterio: " + rule.criterion, action, contrast],
        acceptance=[rule.criterion, "Repetir el control positivo sin reducir el alcance."],
        required_evidence=inputs,
        test_refs=[rule.rule_id + "." + v for v in ("good", "bad", "missing")],
        dependencies=[], stack_variants=[], rollback=rollback,
        review_roles=[role] + (["privacidad"] if rule.extension and role != "privacidad" else []),
        limitations=["Borrador generado por regla. Las referencias de prueba son diseños, no ejecuciones."]
    )

