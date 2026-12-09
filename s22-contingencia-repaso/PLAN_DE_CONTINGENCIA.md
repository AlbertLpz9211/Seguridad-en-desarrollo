# Plan de contingencia — Mesa de ayuda (plantilla del laboratorio S22)

**Seguridad en Desarrollo de Software (DSING007) · IDSE4A · Universidad Nueva Galicia**

Plantilla para la evidencia de la S22. Se llena sobre el laboratorio `s22-contingencia-repaso`
y se entrega con `BITACORA_DE_INCIDENTE.md`. Las fases siguen **NIST SP 800-61r2**
(*Computer Security Incident Handling Guide*).

---

## 1. Alcance y servicio cubierto

| Campo | Valor |
| --- | --- |
| Servicio | Mesa de ayuda (API de tickets) |
| Entorno | Laboratorio, `127.0.0.1:8096`, contenedor `lab-s22` |
| Datos que maneja | Usuario, contraseña, **CURP**, asuntos de tickets |
| Clasificación de los datos | **Sensibles** (la CURP identifica a una persona física; LFPDPPP art. 3) |
| Responsable técnico | *(nombre del alumno)* |
| Responsable de notificar | *(docente / titular)* |

## 2. Qué se considera incidente

| Nivel | Definición | Ejemplo en este laboratorio |
| --- | --- | --- |
| **Sev-1** | Interrupción total o fuga confirmada de datos sensibles | El proceso muere por el pánico (CWE-248); la bitácora con CURP sale del entorno |
| **Sev-2** | Degradación, o fuga posible no confirmada | La bitácora guarda credenciales pero no se ha copiado fuera |
| **Sev-3** | Defecto con impacto acotado, sin datos involucrados | XSS reflejado sin usuarios reales afectados |

## 3. Umbrales de detección (qué dispara la alarma)

| Señal | Umbral | De dónde se saca |
| --- | --- | --- |
| Reinicio del proceso | el campo `arranque` de `/salud` cambia | `curl -s $BASE/salud` |
| Pánico en la bitácora | 1 línea con `panic:` | `docker compose logs api \| grep panic` |
| Respuestas 5xx | más de 1 en 5 minutos | bitácora |
| Credenciales en la bitácora | 1 coincidencia de `clave=` o `curp` | revisión y regla de SAST propia |

> **Lección del laboratorio:** el cliente recibió **202 Accepted** y el servicio murió de todas formas.
> Un monitor que solo mire códigos de respuesta **no detecta este incidente**. Hay que vigilar
> el proceso (`arranque`, reinicios del contenedor), no solo las respuestas.

## 4. Fases

### 4.1 Preparación
- Estado conocido bueno anotado: hora de `arranque` de referencia y lista de tickets.
- Bitácora accesible y con retención definida.
- `BITACORA_DE_INCIDENTE.md` a mano **antes** del incidente.

### 4.2 Detección
- Fuente del aviso: usuario, monitor o revisión.
- Hora del primer síntoma y hora del aviso (no son la misma).

### 4.3 Análisis
- Causa raíz con **archivo y línea**.
- CWE asignado y justificado.
- ¿Hay más de un incidente? *(en este laboratorio: sí, dos)*

### 4.4 Contención
- Qué se pierde al reiniciar: **todo el estado en memoria** (sesiones y tickets).
- Qué sigue filtrándose mientras se atiende: la bitácora **sigue escribiendo** claves y CURP.
- Decisión: ¿se apaga el servicio o se deja corriendo? Justificar.

### 4.5 Erradicación y recuperación
- Corrección desplegada (en el laboratorio: `MODO=seguro`).
- **Prueba de que el arreglo sirve:** la misma petición que tumbó el servicio ahora da `400`.
- Rotación de secretos: las contraseñas y cookies que pasaron por la bitácora **se consideran
  comprometidas** y hay que invalidarlas, aunque el defecto ya esté corregido.
- Purga de las bitácoras que contienen datos sensibles.

### 4.6 Lecciones aprendidas
- Prueba automatizada que lo habría atrapado antes.
- Etapa de la tubería (S21) que lo detecta, y la que no.
- Cambio de proceso, no solo de código.

## 5. Notificación (marco mexicano)

| Pregunta | Referencia |
| --- | --- |
| ¿Hay que notificar al titular de los datos? | **LFPDPPP art. 20**: las vulneraciones que afecten de forma significativa los derechos patrimoniales o morales se informan **de inmediato** al titular, para que tome medidas. |
| ¿Qué se informa? | Naturaleza del incidente, datos comprometidos, recomendaciones al titular, acciones correctivas y cómo obtener más información (**Reglamento de la LFPDPPP, art. 65**). |
| Agravantes | Que los datos sean **sensibles** agrava la sanción (**LFPDPPP arts. 63 y 64**). |

> **Lo que no se debe escribir en el reporte:** un plazo en horas tomado del RGPD europeo (72 h).
> La LFPDPPP dice "de inmediato" y no fija ese número. Citar un plazo que la ley mexicana no
> establece es una errata que cuesta puntos.

## 6. Matriz de los cuatro defectos del laboratorio

| CWE | Severidad propuesta | Detectable por | Fase donde se nota |
| --- | --- | --- | --- |
| **CWE-248 / CWE-754** pánico no capturado | Sev-1 (disponibilidad) | pruebas de tabla; `go vet` **no**; `gosec` **no** | Detección (el servicio se cae) |
| **CWE-532** datos sensibles en bitácora | Sev-1 (confidencialidad) | **solo revisión de código** o reglas propias | Contención (nadie lo reporta) |
| **CWE-79** XSS reflejado | Sev-3 | ZAP (DAST) sí; `gosec` parcialmente | Análisis |
| **CWE-352** CSRF | Sev-2 | ZAP (regla 10202) | Análisis |
