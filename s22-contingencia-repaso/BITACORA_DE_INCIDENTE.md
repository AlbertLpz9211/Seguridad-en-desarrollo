# Bitácora de incidente — *(llenar durante el simulacro)*

**Seguridad en Desarrollo de Software (DSING007) · IDSE4A**
**Alumno(s):** ______________________  **Fecha del simulacro:** ______________

Se llena mientras corre `./simulacro.sh`. Cada fase del guion pide un dato concreto.

---

## Identificación

| Campo | Valor |
| --- | --- |
| Folio del incidente | INC-2026-____ |
| Servicio afectado | Mesa de ayuda (`127.0.0.1:8096`) |
| Severidad asignada | Sev-__ |
| Hora del primer síntoma | |
| Hora del aviso | |
| Hora de cierre | |
| Tiempo fuera de servicio | |

## Fase 1 · Preparación

- Hora de `arranque` de referencia: `____________________`
- Tickets abiertos antes del incidente: `____`

## Fase 2 · Detección

- Cómo llegó el aviso:
- Petición que lo provocó (método, ruta, cuerpo):
- **Código de respuesta que recibió el cliente:** `____`
- ¿Ese código refleja el estado real del servicio? ¿Por qué?

## Fase 3 · Análisis

- Hora de `arranque` después: `____________________`
- ¿Cambió? ¿Qué significa?
- Mensaje del pánico (copiar la línea):
- Archivo y línea de la causa raíz:
- CWE asignado y **por qué ese y no otro**:
- ¿Hay un segundo incidente? ¿Cuál?

## Fase 4 · Contención

- Resultado de reusar la sesión anterior: HTTP `____`
- Qué estado se perdió:
- Qué sigue filtrándose mientras se atiende:
- Decisión tomada (apagar / dejar corriendo) y justificación:

## Fase 5 · Erradicación y recuperación

- Corrección aplicada:
- **Prueba de que sirvió** (petición y respuesta):
- Secretos a rotar:
- Bitácoras a purgar:

## Fase 6 · Lecciones aprendidas

1. Tiempo fuera de servicio y cómo se midió:
2. Prueba automatizada que lo habría atrapado antes de desplegar:
3. Notificación: ¿a quién, en qué plazo y con qué fundamento legal?
4. ¿`restart: unless-stopped` ayudó o escondió el problema?
5. Para cada uno de los cuatro defectos: ¿qué etapa de la tubería de la S21 lo detecta?

| CWE | Etapa que lo detecta | ¿Lo detecta? |
| --- | --- | --- |
| CWE-248 / CWE-754 | | |
| CWE-532 | | |
| CWE-79 | | |
| CWE-352 | | |

## Firma

Responsable técnico: ______________________  Fecha: ____________
