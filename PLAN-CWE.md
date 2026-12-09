# Plan CWE por sesión (S16–S22)

**Asignatura:** Seguridad en Desarrollo de Software (DSING007), Universidad Nueva Galicia.
**Ciclo:** Cuarto cuatrimestre, septiembre – diciembre de 2026. **Docente:** Alberto López García.
**Fecha de corte:** 9 de diciembre de 2026 (S16–S22 completas).

El objetivo es analizar, uno por uno, los CWE más relevantes que encajan con el plan de clase, desde hoy hasta el cierre del cuatrimestre. Cada sesión es un **guion de clase y laboratorio** con el mismo formato del laboratorio de CWE-89 (Notion, «API de alumnos vulnerable en Docker»): una API en Go en Docker que cambia entre `MODO=inseguro` y `MODO=seguro`, con cada archivo comentado línea por línea y salidas reales verificadas.

**Repositorio:** `~/Repositorios/seguridad-desarrollo` → github.com/AlbertLpz9211/Seguridad-en-desarrollo (**público**). Este archivo es la copia maestra del plan; la base de conocimientos solo apunta aquí.

Fuentes:
- Catálogo de los 24 CWE del 1er Parcial: `EXAMEN_PRACTICO_REPLICACION_CWE.md` (Drive, carpeta de la materia).
- Anclas CWE presentadas por los alumnos: Guion S3 del 23 de septiembre de 2026 (Notion), bloques B2 y B5.
- Matriz OWASP↔CWE↔CVSS: `knowledge base/99-referencia/mapa-owasp-cwe-cvss.md` (Drive).
- Calendario y subtemas: `knowledge base/00-mapa-del-curso.md` (Drive) y el plan de clase (xlsx).

---

## 1. Catálogo de los 24 CWE trabajados en el curso (OWASP Top 10:2025)

Estos son los CWE que presentaron los alumnos en la rueda de la S3 y los que pidió el examen práctico del 1er Parcial.

| OWASP 2025 | CWE |
|---|---|
| **A01** Broken Access Control | CWE-862 Missing Authorization · CWE-639 IDOR · CWE-918 SSRF |
| **A02** Security Misconfiguration | CWE-16 Configuration · CWE-209 Mensaje de error con información sensible |
| **A03** Software Supply Chain Failures *(nueva)* | CWE-1395 Componente de terceros vulnerable · CWE-506 Código malicioso embebido |
| **A04** Cryptographic Failures | CWE-327 Algoritmo criptográfico roto · CWE-330 Valores insuficientemente aleatorios |
| **A05** Injection | CWE-89 SQLi · CWE-78 OS Command Injection · CWE-79 XSS |
| **A06** Insecure Design | CWE-657 Violación de principios de diseño seguro |
| **A07** Authentication Failures | CWE-287 Autenticación impropia · CWE-307 Sin límite de intentos · CWE-384 Session Fixation |
| **A08** Software and Data Integrity Failures | CWE-502 Deserialización insegura · CWE-352 CSRF |
| **A09** Logging and Alerting Failures | CWE-778 Registro insuficiente · CWE-117 Log Forging · CWE-532 Datos sensibles en logs |
| **A10** Mishandling of Exceptional Conditions *(nueva)* | CWE-754 Sin comprobar condiciones excepcionales · CWE-755 Mal manejo de excepciones · CWE-248 Pánico no capturado |

> **Ojo:** el enunciado del examen práctico agrupa estos CWE con la numeración OWASP **2021** (A05 Misconfiguration, A06 Vulnerable Components, A02 Crypto, A03 Injection). Lo vigente es la tabla de arriba (2025).

**CWE adicionales que aparecen en el mapa de la base** (no están entre los 24): CWE-863, CWE-22 (A01) · CWE-1004, CWE-614 (A02) · CWE-1357 (A03) · CWE-259, CWE-328 (A04) · CWE-94 (A05) · CWE-256, CWE-501 (A06) · CWE-798 (A07) · CWE-494, CWE-345 (A08) · CWE-391 (A10).

**CWE Top 25 (2025) que cubre el curso:** #1 CWE-79 · #2 CWE-89 · #3 CWE-352 · #4 CWE-862 · #6 CWE-22 · #9 CWE-78 · #17 CWE-863 · #22 CWE-918 · #24 CWE-639.

### Inconsistencias pendientes en el mapa (sin corregir)
- **CWE-209** aparece en dos categorías, A02 y A06. En la S3 se ancló a **A02**.
- **A08** está escrita como "Software *or* Data…". El nombre oficial es "Software **and** Data Integrity Failures".
- **CVE-2024-21626** (runc) se usa como ejemplo en A04 y en A10, y es un ejemplo forzado (ver las erratas del guion S04).

---

## 2. Estado de avance

| CWE | Estado | Material |
|---|---|---|
| CWE-89 SQL Injection | ✅ Revisado (2º Parcial, examen del 11 de noviembre acotado a CWE-89) | `guiones_de_clase/LAB_docker_api_alumnos/`, `segundo parcial/LAB_api_alumnos/` |
| CWE-862, CWE-639 | Visto en S12–S13 (RBAC e IDOR); no se repite | KB 3.3 y 3.3b |
| CWE-307, CWE-287 | ✅ Laboratorio listo y verificado (10/10 pruebas, Docker) para S16 | [`s16-api-jwt-limite-tasa/`](s16-api-jwt-limite-tasa/README.md) |
| CWE-319, CWE-295 | ✅ Laboratorio listo y verificado (8/8 pruebas, Docker, 5 demos) para S17 | [`s17-tls-certificados-hsts/`](s17-tls-certificados-hsts/README.md) |
| CWE-1395, CWE-16, CWE-209 | ✅ Laboratorio listo y verificado (14/14 pruebas, Docker, 8 demos con Nmap, ZAP, govulncheck y osv-scanner) para S18 | [`s18-escaneo-zap-nmap-dependencias/`](s18-escaneo-zap-nmap-dependencias/README.md) |
| CWE-918 SSRF | ✅ Laboratorio listo y verificado (16/16 pruebas, Docker, 10 demos + plantillas de carta y alcance) para S19 | [`s19-pentest-alcance-ssrf/`](s19-pentest-alcance-ssrf/README.md) |
| CWE-502, CWE-117, CWE-778 | ✅ Laboratorio listo y verificado (13/13 pruebas, Docker, 5 demos) para S20 | [`s20-stride-matriz-riesgo/`](s20-stride-matriz-riesgo/README.md) |
| CWE-327, CWE-330, CWE-78 | ✅ Laboratorio listo y verificado (15/15 pruebas, Docker, tubería de CI de 6 etapas, gosec/staticcheck/govulncheck/ZAP) para S21 | [`s21-sast-dast-devsecops/`](s21-sast-dast-devsecops/README.md) |
| CWE-532, CWE-754, CWE-248, CWE-79, CWE-352 | ✅ Laboratorio listo y verificado (10/10 pruebas, Docker, 7 demos + simulacro de incidente de 6 fases) para S22 | [`s22-contingencia-repaso/`](s22-contingencia-repaso/README.md) |
| **Calendario S16–S22** | **✅ COMPLETO** | — |
| CWE-506, CWE-657, CWE-384, CWE-755 | Fuera del calendario a propósito (tarea opcional o profundización) | — |

---

## 3. Calendario CWE × plan de clase (S16–S22)

Horario: lunes de 13:00 a 15:00 (2 h) y miércoles de 10:00 a 11:00 (1 h), grupo IDSE4A, aula 21. El 3er Parcial y el proyecto final son el **16 de diciembre de 2026**.

| Sesión | Fecha | Subtema del plan | CWE a analizar | Por qué encaja |
|---|---|---|---|---|
| **S16** (2 h) | lun 23 nov | 4.2 API: OAuth2, JWT, limitación de tasa | **CWE-307** sin límite de intentos · **CWE-287** autenticación impropia (JWT `alg:none`, secreto comparado con `==`) | Es la evidencia que pide el plan: API con tokens y limitación de tasa |
| **S17** (1 h) | mié 25 nov | 4.3 TLS, certificados, HSTS | **CWE-295** validación de certificado (`InsecureSkipVerify`) · **CWE-319** texto claro / sin HSTS | No están entre los 24, pero son el CWE natural de 4.3 (**confirmado** el 23 de noviembre) |
| **S18** (2 h) | lun 30 nov | 5.1 Escaneo con ZAP, Nmap y dependencias | **CWE-1395** dependencia vulnerable (`govulncheck`) · **CWE-16** cabeceras faltantes (ZAP) · **CWE-209** | Las herramientas de la sesión encuentran justo estos tres |
| **S19** (1 h) | mié 2 dic | 5.1 Pentest: metodología y alcance | **CWE-918** SSRF (`169.254.169.254`, loopback) | Es el hallazgo típico de un pentest y conecta con el alcance autorizado |
| **S20** (2 h) | lun 7 dic | 5.2 STRIDE y matriz de riesgo | **CWE-502** (Tampering) · **CWE-117** y **CWE-778** (Repudiation) | Cada CWE se ubica en una letra de STRIDE y se pondera en la matriz |
| **S21** ✅ (1 h) | mié 9 dic | 5.3 SAST/DAST y DevSecOps | **CWE-327** MD5/SHA-1 · **CWE-330** `math/rand` · **CWE-78** `sh -c` | `gosec` los detecta en CI: el código inseguro rompe la tubería |
| **S22** ✅ (2 h) | lun 14 dic | Contingencia y repaso de U4–U5 | **CWE-532** datos sensibles en logs · **CWE-248/754** pánico que tumba el servicio · repaso de **CWE-79/352** | Son incidentes que activan el plan de contingencia; el repaso cubre 4.1, que entra al 3er Parcial |

**Fuera del calendario** (tarea opcional o de profundización): CWE-657, CWE-506, CWE-384, CWE-755.

---

## 4. Formato de cada sesión (igual al laboratorio de CWE-89)

```
sNN-<tema>/
├── README.md               # guion de clase y laboratorio en un solo documento
├── docker-compose.yml      # puerto publicado SOLO en 127.0.0.1 (8086 o el siguiente libre)
├── montar_laboratorio.sh   # construye, enciende y verifica: salud y aislamiento
├── <scripts de demo>.sh    # ataques con el destino FIJO en 127.0.0.1
└── api/
    ├── Dockerfile          # dos etapas; corre go test antes de compilar; distroless nonroot
    ├── go.mod / go.sum / vendor/   # dependencias vendorizadas (aula sin red)
    ├── main.go             # MODO=inseguro | seguro; comentado línea por línea
    ├── main_test.go        # httptest: el fallo existe (inseguro) / desaparece (seguro)
    └── openapi.yaml
```

Secciones del `README.md`: recuadro legal, sello de verificación, **ficha de cada CWE** (MITRE, OWASP 2025, API Top 10, causa raíz contra síntoma, CIA, mitigación y detección), Parte 0 montaje, Parte 1 encuadre y mapa minuto a minuto (con orden de recorte), Parte 2 bloques con **salidas reales** y preguntas de predicción, Parte 3 trabajo en parejas y ticket, Parte 4 tarea y rúbrica de 100 puntos, Parte 5 errores frecuentes, Parte 6 reactivos para el 3er Parcial, Parte 7 enlace con el curso.

Verificación: Go 1.26, `gofmt` y `go vet` limpios, `go test` en verde, y las salidas tomadas del contenedor real. Al terminar se limpia con `docker compose down --rmi local`.

**Puertos asignados** (ninguno choca; el 8080 lo ocupa revista, el 8087 quedó libre por un salto al numerar la S17):

| Laboratorio | Puerto |
|---|---|
| S16 | `127.0.0.1:8086` |
| S17 | `127.0.0.1:8088` |
| S18 | `127.0.0.1:8089` |
| S19 | `127.0.0.1:8090` |
| S20 | `127.0.0.1:8091` |
| Enigma A / B / C | `127.0.0.1:8092` / `8093` / `8094` |
| S21 | `127.0.0.1:8095` |
| S22 | `127.0.0.1:8096` |

## 5. Decisiones (resueltas el 23 de noviembre de 2026)

1. La S16 no se había impartido y dura 2 h: se prepara con CWE-307 y CWE-287.
2. CWE-295 y CWE-319 **sí** entran (S17, TLS).
3. Por sesión: guion de clase y laboratorio, con el formato del laboratorio de CWE-89 en Notion, en este repositorio.

## 6. Decisiones y hallazgos (9 de diciembre de 2026)

1. **El calendario S16–S22 está completo.** Verificado archivo por archivo contra este plan: cada sesión tiene carpeta, guion, laboratorio en Docker, pruebas en verde y salidas reales.
2. **La S21 se organizó en dos paquetes**, `api/inseguro/` y `api/seguro/`, en lugar de un `if` sobre `MODO` dentro de un solo archivo. Era obligatorio para la pedagogía de la sesión: con todo en un archivo, `gosec` falla en los dos modos y la demostración "tubería verde contra tubería roja" es imposible. El servidor elige el motor por una interfaz que ninguno de los dos paquetes declara (interfaces implícitas de Go).
3. **`gosec` no reporta los CWE del curso.** Dice `CWE-338` para `G404` (en vez de CWE-330) y `CWE-328` para `G401` (en vez de CWE-327, que sí aparece en `G501`/`G505`). No es un error: son CWE hijos o hermanos. Está documentado como errata en la ficha de la S21 y se convirtió en reactivo de parcial.
4. **`gosec` no escribe el archivo de salida cuando no encuentra nada.** Tras correr la tubería en modo seguro, `informes/` solo contiene `gosec-inseguro.json`. Importa para no malinterpretar la evidencia de CI.
5. **ZAP no encuentra ninguna de las tres debilidades de la S21** (`FAIL-NEW: 0`, `WARN-NEW: 3`, `PASS: 65`): solo cabeceras ausentes, que son CWE-16 de la S18. Verificado. Es el mejor argumento del curso sobre los puntos ciegos del DAST.
6. **El pánico de la S22 va dentro de una goroutine a propósito.** `net/http` recupera los pánicos del manejador, así que un pánico ahí no tumbaría el servicio y la sesión perdería su demostración. En una goroutine lanzada por el manejador, el *runtime* termina el proceso: verificado, el campo `arranque` de `/salud` cambia y el contenedor se reinicia.
7. **CWE-532 aparece dos veces en el material**, en la S22 (sesión del calendario) y en el laboratorio enigma B. No es un conflicto: el enigma sirve de repaso o de trabajo previo. Si se reparten los enigmas antes del 14 de diciembre, el B queda resuelto antes de su sesión.
8. **`staticcheck` marcó un SA4000 legítimo** en las pruebas de la S21 (`motor.TokenRecuperacion(42) == motor.TokenRecuperacion(42)`). Se corrigió guardando cada llamada en su variable, y el episodio quedó en el guion como ejemplo real de triaje de hallazgos.
