# S22 · Laboratorio: contingencia y repaso de U4–U5 (CWE-532, CWE-248/754, CWE-79 y CWE-352)

**Universidad Nueva Galicia** · Seguridad en Desarrollo de Software · DSING007 · Grupo IDSE4A · Aula 21
Docente: Mtro. Alberto López García
Sesión 22 · lunes 14 de diciembre de 2026 · **2 horas (13:00 a 15:00)**
Tema oficial: **Contingencia y repaso de las unidades 4 y 5.**
Evidencia del plan: **"Plan de contingencia y bitácora de incidente del simulacro."**
Última sesión antes del **3er Parcial y proyecto final (16 de diciembre de 2026)**.

Un servicio de **mesa de ayuda** en Go con cuatro defectos que no se eligieron al azar: cada uno es un **incidente de verdad**, de los que activan un plan de contingencia. Dos son nuevos de la unidad 5 y dos son **repaso de 4.1**, que entra al parcial.

| CWE | Qué pasa en el laboratorio | Unidad |
| --- | --- | --- |
| **CWE-532** Insertion of Sensitive Information into Log File | La bitácora guarda la contraseña, la **CURP** y la cookie de sesión completa | U5 (nuevo) |
| **CWE-754** Improper Check for Unusual or Exceptional Conditions | No se comprueba que la lista de canales traiga elementos | U5 (nuevo) |
| **CWE-248** Uncaught Exception | El pánico ocurre **en una goroutine**: tumba el **proceso completo** | U5 (nuevo) |
| **CWE-79** XSS reflejado | El panel pega el aviso del visitante dentro del HTML | **repaso 4.1** |
| **CWE-352** CSRF | Cerrar un ticket basta con la cookie, y la cookie va `SameSite=None` | **repaso 4.1** |

Solo biblioteca estándar de Go (`html/template`, `crypto/rand`, `crypto/subtle`, `log`), sin dependencias externas: no hay `vendor/` y la imagen se construye sin Internet.

| Pieza | `inseguro` | `seguro` |
| --- | --- | --- |
| **Bitácora** | método, ruta, **cuerpo completo** y **cookie completa** | método, ruta, `bytes`, y la cookie reducida a 6 caracteres |
| **Notificar** | sin validar la lista; goroutine **sin `recover`** | valida la lista y los canales (400); goroutine con `recover` |
| **Panel** | `fmt.Fprintf` con el texto del visitante | `html/template`, que escapa **según el contexto** |
| **Cerrar ticket** | solo la cookie; `SameSite=None` | doble envío con `X-Token-CSRF` + `SameSite=Lax` |
| **Cookie** | `HttpOnly`, `SameSite=None` | `HttpOnly`, `SameSite=Lax` |

> **Recuadro legal y ético (leer en voz alta).** Laboratorio de **uso didáctico**. La API se publica solo en `127.0.0.1:8096` y todo vive en la red privada de Docker de tu propia máquina. La CURP del laboratorio es **inventada**. Tumbar un servicio, falsificar peticiones o inyectar código en sistemas ajenos sin autorización escrita es delito (Código Penal Federal, arts. 211 bis 1 a 211 bis 7). El simulacro provoca **una sola** caída, en tu propio contenedor, con **una** petición: no es una prueba de carga ni de denegación de servicio, y no se repite en bucle. Rige el marco ético del curso (S2 y S19).

> **Verificado** el 9 de diciembre de 2026 con Go 1.26.5 en el anfitrión, Go 1.26.12 dentro del contenedor, Docker 29.6.2 (Docker Desktop, macOS arm64), imágenes `golang:1.26` y `gcr.io/distroless/static-debian12`. `gofmt -l` sin salida, `go vet` limpio y `go test -count=1 .` da **10/10 PASS** (en el anfitrión y dentro de la construcción de la imagen). Todas las salidas de esta guía se tomaron de la corrida real; las horas, las cookies y los números de goroutine cambian en cada corrida.

---

## Ficha de las cuatro debilidades

| Campo | CWE-532 | CWE-754 + CWE-248 | CWE-79 | CWE-352 |
| --- | --- | --- | --- | --- |
| Nombre MITRE | Insertion of Sensitive Information into Log File | Improper Check for Unusual or Exceptional Conditions · Uncaught Exception | Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting') | Cross-Site Request Forgery |
| En simple | El sistema **anota** lo que debía proteger | Nadie comprobó lo que podía salir mal, y cuando salió mal **se murió todo** | El visitante escribe **parte de la página** | El navegador de la víctima **manda la petición** que quiere el atacante |
| OWASP Top 10:2025 | **A09** Logging and Alerting Failures | **A10** Mishandling of Exceptional Conditions | **A05** Injection | **A08** Software and Data Integrity Failures |
| CWE Top 25 (2025) | — | — | **#1** | **#3** |
| Causa raíz | `log.Printf` con el cuerpo y la cookie | indexar `Canales[0]` sin comprobar la longitud, dentro de una goroutine sin `recover` | `fmt.Fprintf` de texto del cliente en una respuesta `text/html` | la cookie es **la única** prueba de intención, y viaja entre sitios |
| Síntoma | La clave y la CURP visibles en `docker compose logs` | El campo `arranque` de `/salud` **cambia**; el contenedor dice `Up 4 seconds` | `<b>aviso</b>` llega crudo al navegador | El ticket se cierra con una petición que el usuario no quiso |
| Tríada CIA | **C** (credenciales y datos personales) | **A** (servicio caído) e **I** (se pierde el estado y el rastro) | **C** e **I** (se roba la sesión, se altera la página) | **I** (cambia el estado sin consentimiento) |
| Quién lo arregla | El **servidor** (decide qué registra) | El **servidor** (valida y aísla el fallo) | El **servidor** (escapa al generar la página) | El **servidor** (exige una prueba que el otro sitio no puede falsificar) |
| Mitigación en Go | registrar metadatos; `prefijo()` para correlacionar sin reutilizar | `if len(canales) == 0 { 400 }` y `defer recover()` en la goroutine | `html/template` (escapa por contexto), **no** reemplazo de caracteres a mano | doble envío (`X-Token-CSRF` + `subtle.ConstantTimeCompare`) y `SameSite=Lax` |
| Lo detecta | **nada automático**: revisión de código o reglas propias de Semgrep | pruebas de tabla sobre la condición; `gosec` **no** | ZAP (DAST) | ZAP, regla 10202 *Absence of Anti-CSRF Tokens* |

> **Por qué el pánico de este laboratorio mata el proceso.** `net/http` **sí** recupera un pánico que ocurre en el manejador: aborta esa conexión y el servidor sigue vivo. Pero un pánico en una **goroutine que tú lanzaste** no lo recupera nadie: el *runtime* de Go **termina el programa**. Ese es el detalle que convierte un error de programación en una caída total, y es la razón de que la demo use `go func(){…}()`. Dilo con estas palabras en clase, porque es el error conceptual más común: *"en Go, cada goroutine que lanzas es responsable de su propio `recover`"*.

> **Nota honesta sobre `restart: unless-stopped`.** El `docker-compose.yml` lo trae a propósito, así que el servicio **vuelve solo**. Eso es realista (así está configurada media Internet) y es parte de la lección: la recuperación automática **esconde** el incidente. Si nadie mira el campo `arranque` ni los reinicios del contenedor, el defecto puede vivir meses mientras el servicio "funciona".

---

# Parte 0 · Montaje

## 0.1 Prerrequisitos

**Docker** con el daemon activo y **`curl`**. En Windows, Git Bash o WSL para los `.sh`. **No hace falta Go en el anfitrión:** las pruebas corren dentro de la construcción de la imagen.

Puerto **8096** libre: `lsof -i :8096` (macOS/Linux) o `netstat -ano | findstr 8096` (Windows).

## 0.2 Qué es cada archivo

```
s22-contingencia-repaso/
├── README.md                   este guion
├── docker-compose.yml          un servicio en 8096, con restart: unless-stopped
├── montar_laboratorio.sh       levanta y verifica
├── demo.sh                     7 demos de la clase
├── simulacro.sh                EL SIMULACRO: 6 fases de NIST SP 800-61r2
├── PLAN_DE_CONTINGENCIA.md     plantilla de la evidencia (se entrega)
├── BITACORA_DE_INCIDENTE.md    plantilla que se llena durante el simulacro
└── api/
    ├── Dockerfile              dos etapas; corre `go test`; distroless nonroot
    ├── go.mod                  sin dependencias externas
    ├── main.go                 la mesa de ayuda, comentada por bloques de CWE
    ├── main_test.go            10 pruebas de tabla y con httptest
    └── registro_prueba.go      desvía la bitácora para que las pruebas la lean
```

**Por qué `registro_prueba.go` está aparte.** La prueba de CWE-532 tiene que **leer** lo que se registró, así que necesita desviar la salida de `log`. Esa plomería no es parte del servicio y mezclarla con la lógica confundiría a quien lea `main.go`. Separarla es también la respuesta a la pregunta *"¿cómo se prueba una bitácora?"*: haciéndola **inyectable**.

## 0.3 Levantar y verificar (salida real)

```bash
cd s22-contingencia-repaso
chmod +x montar_laboratorio.sh demo.sh simulacro.sh
./montar_laboratorio.sh inseguro
```

Salida real (recortada):

```
>> Levantando la mesa de ayuda en MODO=inseguro (solo 127.0.0.1:8096)
>> Esperando a que la API responda
>> Salud:
{"arranque":"2026-12-09T17:59:49Z","estado":"arriba","modo":"inseguro","servicio":"mesa-de-ayuda"}
>> Verificacion de aislamiento (el puerto debe aparecer SOLO como 127.0.0.1):
SERVICE   PORTS                      STATUS
api       127.0.0.1:8096->8080/tcp   Up Less than a second

>> Listo.
   Demos:     ./demo.sh <nombre>   (./demo.sh sin argumentos lista las demos)
   Simulacro: ./simulacro.sh
   Limpieza:  docker compose down --rmi local
```

**Comprobación de 60 segundos.** Tres cosas: el puerto dice `127.0.0.1`, el `modo` es el que pediste, y **apunta la hora de `arranque`**. Ese último dato es el instrumento de medición de toda la sesión.

## 0.4 El campo `arranque`, o cómo se mide una caída

`/salud` devuelve la hora UTC en que **este proceso** empezó a correr:

```bash
./demo.sh arranque
```

```
-- el campo 'arranque' no cambia mientras el proceso siga vivo:
{"arranque":"2026-12-09T18:01:25Z", …}
{"arranque":"2026-12-09T18:01:25Z", …}
-- si cambia entre dos consultas, hubo un reinicio.
```

Es el truco más barato de observabilidad que existe y vale enseñarlo como patrón: **cualquier servicio debería decir cuándo arrancó**. Sin ese campo, un servicio que se cae y se levanta cada diez minutos parece sano en todos los monitores que solo miran `200 OK`.

## 0.5 Endpoints y cuentas

La mesa acepta **cualquier** usuario con una clave de 8 caracteres o más: no es un laboratorio de autenticación (eso fue la S16). Usa `mesa.control` / `Ventanilla-04`.

| Método | Ruta | Requiere | Qué debilidad toca |
| --- | --- | --- | --- |
| `GET` | `/salud` | — | — (da `modo` y `arranque`) |
| `POST` | `/api/sesion` | `usuario`, `clave`, `curp` | **CWE-532** (lo registra todo), **CWE-352** (atributos de la cookie) |
| `GET` | `/api/tickets` | cookie `sesion` | — |
| `POST` | `/api/tickets/{id}/cerrar` | cookie (+ `X-Token-CSRF` en modo seguro) | **CWE-352** |
| `POST` | `/api/tickets/{id}/notificar` | cookie, JSON `canales` | **CWE-754** y **CWE-248** |
| `GET` | `/panel?mensaje=…` | — | **CWE-79** |

Tickets de ejemplo: `9001`, `9002`, `9003`.

---

# Parte 1 · Encuadre (0 a 10 min)

**Pregunta de arranque:** *"La semana pasada montamos una tubería que revisa cada commit. Supongamos que pasó verde y desplegamos. ¿Se acabaron los incidentes?"*

No. La S21 cerró con una tabla donde la última fila decía que **ninguna** de las tres herramientas encuentra un IDOR. Esta sesión empieza justo ahí: **lo que la tubería no atrapa es lo que termina en un incidente**, y para eso existe un plan de contingencia.

**La idea central de la sesión, en una frase:** un plan de contingencia no es un documento que se escribe después del desastre; es un documento que se **ensaya** antes, con un simulacro, igual que un simulacro de sismo.

**Las seis fases (NIST SP 800-61r2)**, que el grupo va a recorrer de verdad:

| Fase | Pregunta que contesta |
| --- | --- |
| 1 · Preparación | ¿Cuál es el estado normal? ¿Cómo lo sé? |
| 2 · Detección | ¿Cómo me enteré, y cuánto tardé? |
| 3 · Análisis | ¿Qué pasó exactamente, en qué archivo y línea? |
| 4 · Contención | ¿Qué se pierde y qué sigue filtrándose **ahora**? |
| 5 · Erradicación y recuperación | ¿Está corregido? ¿Cómo lo pruebo? |
| 6 · Lecciones aprendidas | ¿Qué cambia para que no vuelva a pasar? |

**Mapa minuto a minuto (2 horas):**

| Minutos | Bloque | Qué pasa |
| --- | --- | --- |
| 0–10 | Parte 1 · Encuadre | las seis fases y el campo `arranque` |
| 10–30 | **B1** · CWE-532: la bitácora que delata | `./demo.sh bitacora` en los dos modos |
| 30–55 | **B2** · CWE-754 y CWE-248: la caída | `./demo.sh caida` · el pánico en una goroutine |
| 55–70 | **B3** · Repaso CWE-79 | `./demo.sh xss` · `html/template` contra `fmt.Fprintf` |
| 70–85 | **B4** · Repaso CWE-352 | `./demo.sh csrf` · doble envío y `SameSite` |
| 85–110 | **B5** · **EL SIMULACRO** | `./simulacro.sh` en parejas, llenando la bitácora |
| 110–120 | Parte 3 · Cierre y repaso del parcial | la tabla de las 7 sesiones |

**Orden de recorte.** Si el tiempo aprieta se recortan **B3** y **B4** (son repaso y los alumnos ya los presentaron en la S3; las pruebas de tabla los demuestran solas). **B2 y B5 no se recortan nunca**: son la evidencia del plan. Si hubiera que recortar de más, B5 se hace con una sola pareja proyectando y el resto llenando la bitácora.

**Válvula de presión.** Si Docker falla en algún equipo, ese alumno trabaja con el compañero de al lado y llena la bitácora con la salida proyectada. La evidencia que se entrega es la **bitácora**, no la captura.

---

# Parte 2 · Bloques de clase (salidas verificadas)

## B1 · CWE-532: la bitácora que delata (10 a 30 min)

```bash
./demo.sh bitacora
```

**Salida real en MODO=inseguro:**

```
-- se inicia sesion enviando clave y CURP en el cuerpo:
{"mensaje":"sesion iniciada","usuario":"mesa.control"}
-- y despues se consulta la lista de tickets, ya con la cookie:
   (hecho)

-- ultimas lineas de la bitacora del contenedor:
api-1 | 2026/12/09 18:00:03 peticion metodo=POST ruta=/api/sesion consulta="" sesion=
        cuerpo={"usuario":"mesa.control","clave":"Ventanilla-04","curp":"RORY940312MNTMRS08"}
api-1 | 2026/12/09 18:00:03 respuesta ruta=/api/sesion duracion=93.417µs
api-1 | 2026/12/09 18:00:03 peticion metodo=GET ruta=/api/tickets consulta=""
        sesion=5bc34fc220c316b18f2101d274974b74fc0cce7da8dbdb25 cuerpo=
api-1 | 2026/12/09 18:00:03 respuesta ruta=/api/tickets duracion=217.083µs
```

**Tres cosas en esta pantalla, en este orden:**

1. **La contraseña en claro**: `clave=Ventanilla-04`.
2. **La CURP**: `RORY940312MNTMRS08`. Dato **personal**, y el que más pesa legalmente.
3. **La cookie de sesión completa**, en la segunda línea. No es un identificador: es un **credencial válido**. Quien lea la bitácora puede usarlo tal cual y entrar como ese usuario.

**Pregunta de predicción antes de verlo:** *"La respuesta de la API no devuelve la contraseña. ¿Dónde más podría quedarse?"*

**Pregunta de fondo para el grupo:** *"¿Quién lee las bitácoras de un sistema real?"* La lista es larga: operaciones, soporte, el agregador de registros (Datadog, Splunk, Loki), los respaldos de ese agregador, y cualquiera con acceso a cualquiera de ellos. **La bitácora casi siempre es menos protegida que la base de datos**, y ahí es donde acaban las credenciales.

**La misma demo en MODO=seguro:**

```bash
./montar_laboratorio.sh seguro
./demo.sh bitacora
```

**Salida real:**

```
api-1 | 2026/12/09 18:00:28 peticion metodo=POST ruta=/api/sesion bytes=78 sesion=(sin sesion)
api-1 | 2026/12/09 18:00:28 peticion metodo=GET  ruta=/api/tickets bytes=0 sesion=fce4db…
```

**Lo importante es lo que NO desapareció.** Sigue habiendo método, ruta, tamaño y hora: la bitácora **sigue sirviendo** para investigar. Y la cookie quedó en `fce4db…`, los primeros 6 caracteres: alcanza para **correlacionar** dos líneas de la misma sesión, no para reutilizarla.

**El error que hay que desarmar aquí.** Un alumno va a decir *"entonces mejor no registrar nada"*. No: eso es **CWE-778**, el defecto de la S20, el opuesto exacto. El objetivo no es registrar menos, es registrar **lo que sirve para investigar y nada de lo que sirve para suplantar**. La frase para el pizarrón: **metadatos sí, contenido no**.

La prueba `TestLaBitacoraNoDebeLlevarDatosSensibles` lo fija en los dos sentidos: comprueba que los tres secretos **aparecen** en modo inseguro y **no aparecen** en modo seguro, y que en **los dos** modos quede registrada la ruta.

## B2 · CWE-754 y CWE-248: la caída que nadie reporta (30 a 55 min)

Vuelve a modo inseguro y **apunta la hora de arranque**:

```bash
./montar_laboratorio.sh inseguro
./demo.sh caida
```

**Salida real:**

```
-- modo y hora de arranque ANTES:
{"arranque":"2026-12-09T17:59:49Z","estado":"arriba","modo":"inseguro","servicio":"mesa-de-ayuda"}

-- se pide notificar SIN canales (lista vacia). Es una peticion valida
   de JSON: el cliente simplemente no mando ningun canal.
{"mensaje":"notificacion encolada"}

-- esperando 6 s y volviendo a preguntar por la salud:
-- estado del contenedor:
SERVICE   STATUS
api       Up 5 seconds
-- salud y hora de arranque DESPUES:
{"arranque":"2026-12-09T18:00:08Z","estado":"arriba","modo":"inseguro","servicio":"mesa-de-ayuda"}
```

**Detente aquí y haz la pregunta:** *"¿Qué respondió el servidor a la petición que lo mató?"*

**`202`, "notificacion encolada".** El cliente recibió una confirmación de éxito, y el proceso murió medio milisegundo después. Es el punto más importante de la sesión: **la respuesta HTTP no es prueba de que el trabajo se hizo**. Un monitor que solo mire códigos de respuesta jamás detecta este incidente.

Y el instrumento que sí lo detecta: `arranque` pasó de `17:59:49` a `18:00:08`. **El proceso no es el mismo.**

El rastro en la bitácora:

```bash
docker compose logs api | grep -A 6 -i panic
```

**Salida real:**

```
api-1 | panic: runtime error: index out of range [0] with length 0
api-1 |
api-1 | goroutine 45 [running]:
api-1 | main.(*mesa).notificar.func2()
api-1 | 	/src/main.go:375 +0xb0
api-1 | created by main.(*mesa).notificar in goroutine 43
api-1 | 	/src/main.go:374 +0x3b0
api-1 | 2026/12/09 18:00:08 mesa de ayuda escuchando en :8080 (MODO=inseguro)
```

**Lee esa traza línea por línea con el grupo:**

- `index out of range [0] with length 0` → se pidió `Canales[0]` sobre una lista vacía. Eso es **CWE-754**: la condición excepcional (lista vacía) nunca se comprobó.
- `goroutine 45 [running]` y `created by … in goroutine 43` → el pánico ocurrió en la goroutine **45**, lanzada desde la **43** (la del manejador HTTP). Eso es **CWE-248**: nadie lo capturó.
- La última línea es el **nuevo** arranque: Docker levantó el proceso otra vez.

**Los dos CWE son uno solo visto desde dos lados.** CWE-754 es *no comprobaste*; CWE-248 es *y cuando falló, nadie lo atrapó*. En el reporte se documentan los dos, con esa relación explícita.

**La pregunta de diseño**, que vale más que la corrección: *"¿Por qué el mismo error en el manejador NO habría tumbado el servicio?"* Porque `net/http` envuelve el manejador con su propio `recover`: aborta esa conexión y sigue. Pero **no puede** envolver una goroutine que tú lanzas: no sabe que existe. **En Go, cada goroutine que lanzas es responsable de su propio `recover`.**

**La corrección, en MODO=seguro**, son dos cosas distintas y las dos hacen falta:

```go
// CWE-754: la condición se comprueba ANTES
if len(entrada.Canales) == 0 {
    fallo(w, http.StatusBadRequest, "hay que indicar al menos un canal")
    return
}
for _, c := range entrada.Canales {
    if c != "correo" && c != "sms" { … }       // lista blanca de canales
}

go func(canales []string) {
    // CWE-248: la goroutine se protege sola
    defer func() {
        if r := recover(); r != nil {
            log.Printf("evento=notificacion_fallida detalle=%v", r)
        }
    }()
    …
}(entrada.Canales)
```

**Salida real en MODO=seguro:**

```
-- se pide notificar SIN canales (lista vacia)…
{"error":"hay que indicar al menos un canal"}

-- salud y hora de arranque DESPUES:
{"arranque":"2026-12-09T18:00:28Z","estado":"arriba","modo":"seguro","servicio":"mesa-de-ayuda"}
```

`400` en lugar de `202`, y el `arranque` **no cambió**.

**Dos detalles de la corrección que vale señalar:**

1. La goroutine recibe `canales` **como parámetro**, no por captura de la variable del manejador. Capturar variables del `request` en una goroutine es una fuente clásica de carreras: el manejador puede terminar y el `request` quedar reciclado.
2. El `recover` **registra un evento** (`notificacion_fallida`). Un `recover` vacío que se traga el error es peor que el pánico: el servicio sigue vivo pero nadie sabe que algo falló. Eso sería **CWE-778**, otra vez el defecto de la S20.

## B3 · Repaso CWE-79: el visitante escribe la página (55 a 70 min)

```bash
./demo.sh xss
```

**Salida real en MODO=inseguro:**

```
-- panel con un aviso que trae una etiqueta HTML:
<p>Aviso: <b>aviso</b></p>
```

**Salida real en MODO=seguro:**

```
<p>Aviso: &lt;b&gt;aviso&lt;/b&gt;</p>
```

En el primero, el navegador recibe una etiqueta `<b>` y la **interpreta**: el visitante aportó *marcado*, no texto. En el segundo recibe `&lt;b&gt;` y lo **muestra** como los caracteres `<b>`. Misma entrada, dos significados.

**La diferencia en el código es una línea:**

```go
// inseguro
fmt.Fprintf(w, "<p>Aviso: %s</p>", mensaje)

// seguro
plantillaPanel.Execute(w, struct{ Mensaje, Modo string }{mensaje, "seguro"})
```

**Por qué `html/template` y no reemplazar caracteres a mano.** `html/template` **analiza la plantilla** y sabe en qué contexto se está insertando cada valor: dentro de un elemento, dentro de un atributo, dentro de un `<script>`, dentro de una URL. Y escapa de forma distinta en cada uno, porque **las reglas son distintas**. Un `strings.ReplaceAll` de `<` y `>` escrito a mano es correcto en el primer caso y **insuficiente** en los otros tres.

`escaparManual` existe en el código justo para esa comparación: `TestEscaparManualCubreLosCincoCaracteres` comprueba los cinco caracteres de HTML (`< > & ' "`). Pregunta al grupo: *"¿Alcanza con esos cinco si el valor va dentro de un atributo `onclick`?"* **No**, y por eso no se escapa a mano.

**Lo que no se debe decir:** que `text/template` "es la versión insegura de `html/template`". `text/template` es para generar texto que no es HTML (correos en texto plano, configuraciones, SQL —aunque para SQL se usan parámetros—). No es insegura: **es para otra cosa**. Usarla para HTML sí es el error.

## B4 · Repaso CWE-352: la petición que el usuario no quiso (70 a 85 min)

```bash
./demo.sh csrf
```

**Salida real en MODO=inseguro:**

```
-- atributos de la cookie de sesion:
#HttpOnly_127.0.0.1 | FALSE | / | FALSE | 0 | sesion | 3280f561865ac895cf5554e627fd3d1a…

-- se cierra el ticket 9001 con la SOLA cookie, sin token anti-CSRF:
{"mensaje":"ticket cerrado","ticket":{"id":9001,"asunto":"No puedo entrar a la plataforma",
 "estado":"cerrado","alumno":"ana.ramirez","atendido_por":"mesa.control"}}
```

**Salida real en MODO=seguro:**

```
{"error":"token anti-CSRF ausente o invalido"}
```

**La pregunta que ordena el bloque:** *"La cookie es `HttpOnly`, así que ningún script puede leerla. ¿Protege eso contra CSRF?"*

**No, y aquí está el nudo.** CSRF **no necesita leer** la cookie: necesita que el **navegador la envíe**, y eso lo hace el navegador solo, en cada petición al dominio. Un formulario alojado en otro sitio que haga `POST` a `/api/tickets/9001/cerrar` sale con la cookie de la víctima. `HttpOnly` protege contra **XSS** (que un script robe la cookie); contra CSRF no hace nada. Son defensas para problemas distintos.

**Lo que sí protege, y por qué funciona:**

| Defensa | Por qué el otro sitio no puede saltarla |
| --- | --- |
| **Doble envío** (`X-Token-CSRF` + cookie) | Un formulario cruzado **no puede poner cabeceras propias**, y la política de mismo origen le impide **leer** la respuesta donde venía el token |
| **`SameSite=Lax`** | El navegador **no envía** la cookie en peticiones `POST` que nacen en otro sitio |
| `subtle.ConstantTimeCompare` | compara el token sin filtrar información por tiempos |

En modo inseguro la cookie va `SameSite=None`, que es *"mándala siempre, incluso entre sitios"*. `TestAtributoSameSiteDeLaCookie` lo fija como contrato: `None` en inseguro, `Lax` en seguro, y `HttpOnly` en los dos.

**Las tres defensas se suman, no se eligen.** `SameSite=Lax` es el piso que da el navegador; el token es la defensa del servidor, que funciona incluso con un navegador viejo o una configuración rara.

## B5 · EL SIMULACRO (85 a 110 min)

Aquí se produce la evidencia del plan. En parejas, con `BITACORA_DE_INCIDENTE.md` abierto:

```bash
./montar_laboratorio.sh inseguro
./simulacro.sh
```

El guion se detiene en cada fase esperando Enter. **Nadie avanza sin haber escrito el dato que la fase pide.**

Lo que el grupo va a descubrir, fase por fase (todas las salidas verificadas):

| Fase | Lo que sale | Lo que hay que entender |
| --- | --- | --- |
| **1 · Preparación** | `arranque = 2026-12-09T18:01:25Z` y 3 tickets abiertos | sin estado de referencia **no se puede** detectar nada |
| **2 · Detección** | la petición devuelve `202 notificacion encolada` | el éxito reportado **no** es el estado real |
| **3 · Análisis** | `CAMBIO: 18:01:25 -> 18:01:27`, `Up 4 seconds`, la traza del pánico con `main.go:375` | causa raíz con archivo y línea |
| **4 · Contención** | reusar la sesión anterior da **HTTP 401**; la bitácora **sigue** registrando `clave=Ventanilla-04` y la CURP | **hay dos incidentes**, y el segundo nadie lo reporta |
| **5 · Recuperación** | la misma petición ahora da `400`; la bitácora dice `bytes=78 sesion=(sin sesion)` | la **prueba** de que el arreglo sirve |
| **6 · Lecciones** | cinco preguntas de cierre | qué cambia en el proceso, no solo en el código |

**El momento clave es la fase 4.** El grupo llega concentrado en la caída —que es ruidosa, visible y se arregló en minutos— y ahí descubre que **el incidente grave es el otro**: la bitácora llevaba semanas guardando contraseñas y CURP, nadie se quejó, ningún monitor se encendió, y ese es el que obliga a notificar a los titulares de los datos. Dilo explícitamente: **los incidentes que se notan no son los más graves; son los que se notan.**

**Fase 4, el dato que tienen que anotar:** reusar la cookie anterior al reinicio devuelve `401`. Dos lecturas, las dos válidas: (a) se perdió el estado en memoria, así que el incidente **también** afectó a los usuarios que no provocaron nada; (b) no hay persistencia, así que **tampoco quedó rastro** de lo que hacía el atacante antes de la caída. Un pánico es, de regalo, un borrador de evidencia.

---

# Parte 3 · Cierre y repaso del parcial (110 a 120 min)

**La tabla de las siete sesiones.** Proyéctala y pide al grupo que la complete de memoria antes de mostrar la última columna:

| Sesión | Tema | CWE | ¿Lo encuentra una herramienta? |
| --- | --- | --- | --- |
| S16 | API, JWT y límite de tasa | CWE-307, CWE-287 | parcialmente (ZAP ve la falta de límite) |
| S17 | TLS, certificados y HSTS | CWE-319, CWE-295 | **sí** (`gosec` G402, ZAP, `testssl`) |
| S18 | Escaneo con ZAP, Nmap, dependencias | CWE-1395, CWE-16, CWE-209 | **sí**, es su especialidad |
| S19 | Pentest, alcance y SSRF | CWE-918 | parcialmente (`gosec` G107 ve la URL variable) |
| S20 | STRIDE y matriz de riesgo | CWE-502, CWE-117, CWE-778 | **no** las tres: hacen falta pruebas propias |
| S21 | SAST, DAST y DevSecOps | CWE-327, CWE-330, CWE-78 | **sí**, `gosec` las tres |
| **S22** | Contingencia y repaso | CWE-532, CWE-754/248, CWE-79, CWE-352 | **CWE-532 no la encuentra nada automático** |

**La conclusión del curso, en una frase:** las herramientas garantizan el piso; el criterio humano pone el techo; y el plan de contingencia es lo que queda cuando los dos fallan.

**Qué entra al 3er Parcial (16 de diciembre):** unidades 4 y 5 completas. De esta sesión: las seis fases de NIST, la diferencia entre CWE-532 y CWE-778, por qué un pánico en una goroutine tumba el proceso, la diferencia entre `HttpOnly` y `SameSite`, y por qué `html/template` no se sustituye escapando a mano.

---

# Parte 4 · Tarea

**Evidencia del plan:** *"Plan de contingencia y bitácora de incidente del simulacro."*
**Entrega:** lunes **15 de diciembre de 2026**, 23:59, en el grupo de la materia. Un PDF.
*(Es el día antes del parcial a propósito: sirve de repaso.)*

**Qué entregar:**

1. **`BITACORA_DE_INCIDENTE.md` llena**, con las salidas reales de tu corrida (no las de este guion: las horas y las cookies tienen que ser las tuyas).
2. **`PLAN_DE_CONTINGENCIA.md` adaptado** a la mesa de ayuda, con los umbrales de detección de la §3 justificados: ¿por qué ese umbral y no otro?
3. **Reporte de los cuatro defectos**: CWE, archivo y línea, corrección concreta, y **qué etapa de la tubería de la S21 lo detecta o por qué ninguna lo hace**.
4. **Un quinto defecto propio.** Agrega a `MODO=inseguro` **una** debilidad más de las vistas en el curso, con su prueba en `main_test.go` que falle en inseguro y pase en seguro. **Las 10 pruebas actuales deben seguir en verde.**
5. **Media cuartilla** sobre la fase 4: ¿por qué el incidente grave fue el que nadie reportó? ¿Qué habría que cambiar en el **proceso** (no en el código) para detectarlo?

**Rúbrica (100 puntos):**

| Criterio | Puntos |
| --- | --- |
| Bitácora completa, con salidas reales propias y las horas coherentes | 25 |
| Plan de contingencia adaptado, con umbrales **justificados** | 15 |
| Los cuatro defectos con CWE, línea y corrección concreta | 20 |
| Para cada defecto: qué herramienta lo detecta y cuál no, bien argumentado | 10 |
| Quinto defecto propio, con prueba que falle en rojo y pase en verde | 20 |
| Media cuartilla sobre la fase 4 | 10 |

**Penalizaciones:** citar el plazo de 72 h del RGPD como si fuera mexicano, −10 (la LFPDPPP dice "de inmediato"). Confundir CWE-532 con CWE-778, −10. Decir que `HttpOnly` protege contra CSRF, −10. Entregar las salidas copiadas de este guion, −15.

---

# Parte 5 · Errores frecuentes y qué decir

| Error del alumno | Qué contestar |
| --- | --- |
| "Entonces hay que registrar menos" | No: hay que registrar **otra cosa**. Metadatos sí, contenido no. Registrar menos es CWE-778, el defecto de la S20. |
| "El servicio se recuperó solo, no fue grave" | Se recuperó porque el `docker-compose.yml` lo reinicia. Se perdieron todas las sesiones y el rastro. Y la recuperación automática **esconde** el defecto. |
| "El pánico lo recupera `net/http`" | **Solo** en el manejador. En una goroutine que tú lanzas, no: el *runtime* termina el programa. |
| "Le pongo un `recover` global y listo" | No existe un `recover` global en Go: `recover` solo funciona en la goroutine donde está el `defer`. Y un `recover` que no registra nada es peor que el pánico. |
| "La cookie es `HttpOnly`, estoy protegido de CSRF" | `HttpOnly` protege contra **XSS**. CSRF no necesita leer la cookie, solo que el navegador la mande. |
| "Con `SameSite=Lax` ya no necesito token" | Es el piso que da el navegador. Las dos defensas se suman: el token funciona también con navegadores viejos o configuraciones raras. |
| "Escapo `<` y `>` y ya no hay XSS" | Depende del **contexto**. Dentro de un atributo o de un `<script>` las reglas son otras. Por eso se usa `html/template`. |
| "`text/template` es la versión insegura" | Es para texto que no es HTML. No es insegura: es para otra cosa. |
| "Respondió 202, el trabajo se hizo" | El 202 significa "la acepté", no "la hice". Aquí el proceso murió después de responderlo. |
| "Hay que notificar en 72 horas" | Ese es el RGPD europeo. La **LFPDPPP art. 20** dice "de inmediato". No inventes plazos. |

---

# Parte 6 · Reactivos para el 3er Parcial (16 de diciembre)

1. Explica por qué un pánico en un manejador de `net/http` no tumba el servidor y uno en una goroutine sí.
2. Da un ejemplo de línea de bitácora que cumpla las dos cosas: sirve para investigar y no permite suplantar a nadie.
3. Diferencia CWE-532 de CWE-778 con un ejemplo de cada una.
4. Un servicio responde `200 OK` a todas las peticiones y se reinicia cada 10 minutos. ¿Qué dato de `/salud` lo delataría?
5. ¿`HttpOnly` protege contra CSRF? ¿Y `SameSite=Lax` contra XSS? Justifica las dos.
6. ¿Por qué `html/template` escapa distinto el mismo valor en `<p>{{.X}}</p>` que en `<a href="{{.X}}">`?
7. Ordena las seis fases de NIST SP 800-61r2 y di qué pregunta contesta cada una.
8. En el simulacro hubo dos incidentes. ¿Cuál obliga a notificar a los titulares de los datos y con qué fundamento legal?
9. CWE-754 y CWE-248 aparecen juntos en este laboratorio. ¿Son el mismo defecto? Explica la relación.
10. ¿Qué defecto de las sesiones S16 a S22 **no** encontraría ninguna herramienta automática, y por qué?

---

# Parte 7 · Enlace con el curso

- **Viene de la S20** (STRIDE y matriz de riesgo): CWE-532 es la tercera pata de A09, junto con CWE-117 y CWE-778 que se vieron allá. Las tres se ponderan en la misma matriz de riesgo.
- **Viene de la S21** (SAST/DAST y DevSecOps): la tabla de la Parte 3 cierra lo que allá quedó abierto. **CWE-532 es el caso límite del curso**: ninguna de las tres herramientas la encuentra, y es la de mayor impacto legal.
- **Viene de la unidad 4** (4.1): CWE-79 y CWE-352 son el repaso, y entran al parcial.
- **Va al 3er Parcial y al proyecto final** (16 de diciembre): el plan de contingencia de esta sesión es parte de los entregables del proyecto.

---

## Limpieza al terminar

```bash
docker compose down --rmi local
docker ps          # no debe quedar ningun contenedor del laboratorio
docker images      # no debe quedar lab-s22
```

> **Ojo con `restart: unless-stopped`.** Mientras el laboratorio esté levantado, Docker reinicia el contenedor cada vez que muera. Para dejar de hacer pruebas hay que bajarlo con `docker compose down`, no basta con `docker stop` (volvería a arrancar al reiniciar Docker).
