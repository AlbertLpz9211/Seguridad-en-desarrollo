# S21 · Laboratorio: SAST, DAST y DevSecOps (CWE-327, CWE-330 y CWE-78)

**Universidad Nueva Galicia** · Seguridad en Desarrollo de Software · DSING007 · Grupo IDSE4A · Aula 21
Docente: Mtro. Alberto López García
Sesión 21 · miércoles 9 de diciembre de 2026 · **1 hora (10:00 a 11:00)**
Tema oficial: **5.3 Herramientas de análisis estático y dinámico; integración de la seguridad en el ciclo de desarrollo (DevSecOps).**
Evidencia del plan: **"Tubería de integración continua con etapas de seguridad y reporte de hallazgos."** · Criterio: **BC-5**

Hoy el alumno no busca el defecto a mano: **lo busca una herramienta**. El laboratorio es un "portal de becas" en Go con **dos motores intercambiables** que cumplen la misma interfaz:

| Paquete | Qué hace | Qué encuentra `gosec` |
| --- | --- | --- |
| `api/inseguro/` | MD5 sin sal, SHA-1, `math/rand`, `sh -c` | **6 hallazgos** → la tubería se rompe (salida 1) |
| `api/seguro/` | PBKDF2-SHA256, SHA-256, `crypto/rand`, argv fijo | **0 hallazgos** → la tubería sigue (salida 0) |

Esa separación en dos paquetes es el centro de la sesión: **el mismo comando** (`gosec ./<paquete>/...`) rompe o no la tubería según el código que analice. Así se ve, sin discursos, qué significa "shift left".

| CWE | Dónde | Regla de `gosec` |
| --- | --- | --- |
| **CWE-327** algoritmo criptográfico roto | `inseguro.go:38` (MD5), `:53` (SHA-1), `:19-20` (importaciones) | **G401**, **G501**, **G505** |
| **CWE-330** valores insuficientemente aleatorios | `inseguro.go:64` (`math/rand`) | **G404** |
| **CWE-78** inyección de comandos del SO | `inseguro.go:83` (`exec.Command("sh","-c",…)`) | **G204** |

Solo se usa la biblioteca estándar de Go (`crypto/pbkdf2`, `crypto/rand`, `crypto/sha256`), sin dependencias externas: no hay `vendor/` y la imagen de la API se construye sin Internet.

> **Recuadro legal y ético (leer en voz alta).** Laboratorio de **uso didáctico**. La API se publica solo en `127.0.0.1:8095` y las herramientas corren en la red privada de Docker de tu propia máquina. **Ninguna demo de esta sesión ataca nada**: todas son análisis estático, pruebas de tabla sobre funciones puras, o consultas normales a la propia API. Correr un escáner (ZAP, Nmap, `gosec`) contra sistemas ajenos sin autorización escrita es delito (Código Penal Federal, arts. 211 bis 1 a 211 bis 7) y, además, rompe el marco de alcance que se fijó en la S19. Rige el marco ético del curso.

> **Verificado** el 9 de diciembre de 2026 con Go 1.26.5 en el anfitrión y Go 1.26.12 dentro de los contenedores, Docker 29.6.2 (Docker Desktop, macOS arm64), imágenes `golang:1.26` y `gcr.io/distroless/static-debian12`. Herramientas con versión **fija**: `gosec v2.22.9`, `staticcheck 2025.1.1 (0.6.1)`, `govulncheck v1.1.4`. `gofmt -l` sin salida, `go vet ./...` limpio y `go test -count=1 ./...` da **15/15 PASS** (en el anfitrión y dentro de la construcción de la imagen). Todas las salidas de esta guía se tomaron de la corrida real; los hash de PBKDF2, los tokens de `crypto/rand` y las horas cambian en cada corrida.

---

## Ficha de las tres debilidades

| Campo | CWE-327 | CWE-330 | CWE-78 |
| --- | --- | --- | --- |
| Nombre MITRE | Use of a Broken or Risky Cryptographic Algorithm | Use of Insufficiently Random Values | Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection') |
| En simple | El candado está roto y se sabe desde hace años | El "azar" se puede adivinar | El dato del usuario se vuelve parte de un comando |
| OWASP Top 10:2025 | **A04** Cryptographic Failures | **A04** Cryptographic Failures | **A05** Injection |
| OWASP API Security Top 10:2023 | API2 (autenticación) por la vía de las claves | API2 (el código de recuperación es un credencial) | API8 (mala configuración / ejecución) |
| CWE Top 25 (2025) | — | — | **#9** |
| Causa raíz | Elegir un algoritmo que la comunidad ya retiró, y usarlo **sin sal** y de una sola pasada | Usar un generador pensado para simulaciones, sembrado con un valor predecible | Entregar a un **intérprete** una cadena que contiene texto del usuario |
| Síntoma | Dos cuentas con la misma clave tienen el mismo hash; el sello de 40 caracteres | El mismo código de recuperación se repite dentro del mismo segundo | El campo `comando` de la respuesta trae el `;` del usuario dentro de la orden |
| Tríada CIA | **C** (se revierten las claves), **I** (se falsifica el sello) | **C** e **I** (se toma la cuenta ajena con un código adivinado) | **C**, **I** y **A** (se ejecuta lo que el atacante quiera) |
| Mitigación en Go | `pbkdf2.Key(sha256.New, …, 210000, 32)` con sal de 16 bytes por cuenta; `sha256.Sum256` para sellos | `crypto/rand.Read` (32 bytes) y `rand.Int` para rangos | Lista blanca + armar el nombre en Go; si hace falta un proceso, `exec.Command(prog, arg1, arg2)` con **argv fijo**, nunca `sh -c` |
| Lo detecta | **`gosec`** G401/G501/G505 | **`gosec`** G404 | **`gosec`** G204 |
| NO lo detecta | `go vet`, `staticcheck`, `govulncheck` | `go vet`, `staticcheck`, `govulncheck` | `go vet`, `staticcheck`, `govulncheck` |

> **Errata importante que hay que decir en clase.** `gosec` **no** reporta los números de CWE que usa el curso: para `G404` dice **CWE-338** y para `G401` dice **CWE-328**. Ninguna de las dos está mal: CWE-338 (*Use of Cryptographically Weak PRNG*) es **hija** de CWE-330, y CWE-328 (*Use of Weak Hash*) es **hermana** de CWE-327, que sí aparece en `G501`/`G505`. La lección es directa: **la herramienta sugiere un CWE, no lo decide**. En el reporte que se entrega, el CWE lo elige y lo justifica la persona.

> **Nota honesta sobre el modo inseguro y `sh`.** La imagen final es `distroless`, así que **no hay `/bin/sh`** y el motor inseguro falla al invocarlo (`exec: "sh": executable file not found in $PATH`). Eso es **defensa en profundidad**, no la corrección del defecto: el código sigue armando mal el comando, y por eso `gosec` lo marca igual. Si el mismo código corriera sobre `alpine` o `debian`, el defecto sería explotable. **No digas en clase que "está arreglado porque falla".**

---

# Parte 0 · Montaje

## 0.1 Prerrequisitos

**Docker** con el daemon activo y **`curl`**. En Windows, usar Git Bash o WSL para los `.sh`. **No hace falta Go en el anfitrión:** las pruebas corren dentro de la construcción de la imagen y las herramientas viven en su propio contenedor.

**Internet: solo la primera vez.** La imagen `herramientas/` instala `gosec`, `staticcheck` y `govulncheck` al construirse (~1 min). La etapa de `govulncheck` consulta `https://vuln.go.dev` en cada corrida. La demo `dast` descarga la imagen de ZAP (~1,4 GB): si ya hiciste la S18, **ya la tienes**.

Puerto **8095** libre. Comprobación: `lsof -i :8095` (macOS/Linux) o `netstat -ano | findstr 8095` (Windows).

## 0.2 Qué es cada archivo

```
s21-sast-dast-devsecops/
├── README.md                este guion
├── docker-compose.yml       3 servicios: api (8095), sast y dast (en perfiles)
├── montar_laboratorio.sh    levanta la API y construye la caja de herramientas
├── tuberia.sh               LA TUBERÍA: 6 etapas, rompe con salida 1
├── demo.sh                  las 10 demos de la clase
├── informes/                salida de gosec y de ZAP (ignorada por Git)
├── herramientas/
│   └── Dockerfile           gosec + staticcheck + govulncheck, versiones fijas
└── api/
    ├── Dockerfile           dos etapas; corre `go test ./...`; distroless nonroot
    ├── go.mod               sin dependencias externas
    ├── main.go              servidor HTTP: elige el motor y atiende; SIN cripto
    ├── main_test.go         15 pruebas de tabla y con httptest
    ├── inseguro/
    │   └── inseguro.go      CWE-327, CWE-330, CWE-78 (94 líneas, 6 hallazgos)
    └── seguro/
        └── seguro.go        las tres mitigaciones (0 hallazgos)
```

**Por qué `main.go` no tiene criptografía.** Para que la tubería pueda señalar al **paquete** culpable. Si todo viviera en un archivo, `gosec` fallaría siempre y la demostración "verde contra rojo" sería imposible. Es la misma razón por la que en un proyecto real la criptografía se concentra en un paquete pequeño y auditable.

## 0.3 Levantar y verificar (salida real)

```bash
cd s21-sast-dast-devsecops
chmod +x montar_laboratorio.sh tuberia.sh demo.sh
./montar_laboratorio.sh inseguro
```

Salida real (recortada):

```
>> Levantando la API en MODO=inseguro (solo 127.0.0.1:8095)
>> Esperando a que la API responda
>> Salud:
{"estado":"arriba","modo":"inseguro","servicio":"portal-becas"}
>> Verificacion de aislamiento (el puerto debe aparecer SOLO como 127.0.0.1):
SERVICE   PORTS
api       127.0.0.1:8095->8080/tcp

>> Construyendo la caja de herramientas de SAST (solo la primera vez)
>> Herramientas listas:
staticcheck 2025.1.1 (0.6.1)
Go: go1.26.12

>> Listo.
   Tuberia:   ./tuberia.sh inseguro   ·   ./tuberia.sh seguro
   Demos:     ./demo.sh <nombre>      (./demo.sh sin argumentos lista las demos)
   Limpieza:  docker compose down --rmi local
```

**Comprobación de 60 segundos.** El puerto dice `127.0.0.1:8095->8080/tcp`, **no** `0.0.0.0`. Si dice `0.0.0.0`, alguien editó el `docker-compose.yml`: detener y corregir antes de seguir.

Para cambiar de motor, el mismo guion con el otro argumento (reconstruye y reinicia):

```bash
./montar_laboratorio.sh seguro
curl -s http://127.0.0.1:8095/salud
# {"estado":"arriba","modo":"seguro","servicio":"portal-becas"}
```

## 0.4 Los dos motores, lado a lado

Esto es lo único que cambia entre los dos paquetes. Vale la pena proyectarlo.

| | `inseguro/inseguro.go` | `seguro/seguro.go` |
| --- | --- | --- |
| `HashClave` | `md5.Sum([]byte(clave))`, la sal se **ignora** | `pbkdf2.Key(sha256.New, clave, sal, 210000, 32)` |
| `NuevaSal` | devuelve `""` | 16 bytes de `crypto/rand`, en hex |
| `Sello` | `sha1.Sum(datos)` → 40 hex | `sha256.Sum256(datos)` → 64 hex |
| `TokenRecuperacion` | `rand.New(rand.NewSource(semilla)).Intn(1000000)` → 6 dígitos | `crypto/rand.Read(32 bytes)` → 64 hex; la semilla se **ignora** |
| `NombreRespaldo` | `exec.Command("sh","-c", "echo respaldo-"+etiqueta+"…")` | lista blanca `^[A-Za-z0-9_-]{1,40}$` + `fmt.Sprintf` en Go |

La interfaz que los dos cumplen está en `main.go` y no la declara ninguno de los dos paquetes: **en Go las interfaces se satisfacen de forma implícita**. Ese detalle es el que permite cambiar de motor con una variable de entorno y sin tocar el servidor.

## 0.5 Endpoints

| Método | Ruta | Cuerpo / parámetros | Qué debilidad toca |
| --- | --- | --- | --- |
| `GET` | `/salud` | — | — (dice el modo) |
| `POST` | `/api/registro` | `usuario`, `clave` (8–128) | **CWE-327** (devuelve el hash a propósito, para la clase) |
| `POST` | `/api/sesion` | `usuario`, `clave` | **CWE-327** |
| `POST` | `/api/recuperacion` | `usuario` | **CWE-330** |
| `POST` | `/api/respaldo` | `etiqueta` | **CWE-78** |
| `GET` | `/api/sello` | `texto` | **CWE-327** |

> **Por qué `/api/registro` devuelve el hash.** En un sistema real **jamás** se devuelve. Aquí se hace para que la clase vea con sus ojos que dos cuentas distintas con la misma clave tienen el mismo resumen. Dilo en voz alta: es una licencia didáctica, no un patrón.

---

# Parte 1 · Encuadre (0 a 8 min)

**Pregunta de arranque, antes de abrir nada:** *"En las cinco sesiones anteriores ustedes encontraron los defectos leyendo el código y probando a mano. ¿Cuántos defectos se les escaparon? ¿Cómo lo sabrían?"*

La respuesta honesta es que no se sabe. De ahí sale la sesión: las herramientas no sustituyen el criterio, pero **sí garantizan el piso**. Lo que una herramienta encuentra, lo encuentra siempre, en cada *commit*, a las 3 de la mañana y sin que nadie se acuerde de revisarlo.

**Los tres tipos de herramienta, con una frase cada uno:**

| Tipo | Qué mira | Cuándo corre | Herramienta de hoy | Su punto ciego |
| --- | --- | --- | --- | --- |
| **SAST** (estático) | el **código fuente**, sin ejecutarlo | en cada *commit* | `gosec` | no sabe si ese código se usa de verdad → **falsos positivos** |
| **DAST** (dinámico) | la **aplicación en marcha**, desde fuera | sobre un despliegue | ZAP | no ve el código → no dice la línea, y solo prueba lo que alcanza |
| **SCA** (dependencias) | la lista de **dependencias** | en cada *commit* y a diario | `govulncheck` | solo sabe de fallos **ya publicados** |

**Mapa minuto a minuto (1 hora):**

| Minutos | Bloque | Qué pasa |
| --- | --- | --- |
| 0–8 | Parte 1 · Encuadre | SAST / DAST / SCA y la pregunta de arranque |
| 8–20 | **B1** · El mismo comando, dos resultados | `./demo.sh comparar` → salida 1 contra salida 0 |
| 20–32 | **B2** · CWE-327 en marcha | `./demo.sh hashes` y `sello` en los dos modos |
| 32–40 | **B3** · CWE-330 en marcha | `./demo.sh aleatorio` en los dos modos |
| 40–48 | **B4** · CWE-78 y el intérprete | `./demo.sh respaldo` en los dos modos |
| 48–56 | **B5** · La tubería completa | `./tuberia.sh` y el reporte JSON |
| 56–60 | Parte 3 · Ticket de salida | tres preguntas en papel |

**Orden de recorte si se va el tiempo** (la sesión es de 1 hora y se va rápido): se recorta **B3** (CWE-330 se puede dejar para la tarea, porque la prueba de tabla lo demuestra sola), luego **B4**. **B1 y B5 no se recortan nunca**: son la evidencia del plan.

**Válvula de presión.** Si Docker se atora en algún equipo, ese alumno trabaja con el compañero de al lado y además puede leer el reporte JSON ya generado en `informes/gosec-inseguro.json`, que se reparte por el grupo de la materia.

---

# Parte 2 · Bloques de clase (salidas verificadas)

## B1 · El mismo comando, dos resultados (8 a 20 min)

Este bloque es la sesión entera en dos minutos.

```bash
./demo.sh comparar
```

**Salida real:**

```
== inseguro/ ==
codigo de salida: 1
== seguro/ ==
codigo de salida: 0

1 = la tuberia se rompe · 0 = la tuberia sigue
```

**Pregunta de predicción antes de verlo:** *"Es el mismo comando y el mismo proyecto. ¿Por qué uno da 1 y el otro 0?"*

Ahora el detalle:

```bash
./demo.sh sast-inseguro
```

**Salida real (los 6 hallazgos, recortados a lo esencial):**

```
Results:

[/codigo/inseguro/inseguro.go:64] - G404 (CWE-338): Use of weak random number generator
    (math/rand or math/rand/v2 instead of crypto/rand) (Confidence: MEDIUM, Severity: HIGH)
    63: func (Motor) TokenRecuperacion(semilla int64) string {
  > 64: 	fuente := rand.New(rand.NewSource(semilla))
    65: 	return fmt.Sprintf("%06d", fuente.Intn(1000000))

[/codigo/inseguro/inseguro.go:53] - G401 (CWE-328): Use of weak cryptographic primitive
    (Confidence: HIGH, Severity: MEDIUM)
  > 53: 	suma := sha1.Sum(datos)

[/codigo/inseguro/inseguro.go:38] - G401 (CWE-328): Use of weak cryptographic primitive
    (Confidence: HIGH, Severity: MEDIUM)
  > 38: 	suma := md5.Sum([]byte(clave))

[/codigo/inseguro/inseguro.go:83] - G204 (CWE-78): Subprocess launched with variable
    (Confidence: HIGH, Severity: MEDIUM)
  > 83: 	salida, err := exec.Command("sh", "-c", orden).Output()

[/codigo/inseguro/inseguro.go:20] - G505 (CWE-327): Blocklisted import crypto/sha1:
    weak cryptographic primitive (Confidence: HIGH, Severity: MEDIUM)
  > 20: 	"crypto/sha1"

[/codigo/inseguro/inseguro.go:19] - G501 (CWE-327): Blocklisted import crypto/md5:
    weak cryptographic primitive (Confidence: HIGH, Severity: MEDIUM)
  > 19: 	"crypto/md5"

Summary:
  Files  : 1
  Lines  : 94
  Nosec  : 0
  Issues : 6
```

**Tres cosas que señalar en esta pantalla:**

1. **Línea exacta y fragmento de código.** Eso es lo que da el SAST y el DAST no puede dar.
2. **Seis hallazgos para tres debilidades.** MD5 y SHA-1 se cuentan dos veces: una por la **importación** (`G501`, `G505`) y otra por el **uso** (`G401`). No son seis problemas distintos: son tres, vistos por dos reglas. Al redactar el reporte se **consolidan**.
3. **El CWE que sugiere la herramienta no es el del curso** (CWE-338 y CWE-328 en lugar de CWE-330 y CWE-327). Ver la errata de la ficha. Pregunta para el grupo: *"¿Quién decide el CWE del reporte, gosec o ustedes?"*

Y el otro lado:

```bash
./demo.sh sast-seguro
```

**Salida real:**

```
== gosec sobre seguro/ (sin salida = sin hallazgos) ==
codigo de salida: 0
```

**Sin salida.** Una herramienta que no dice nada es una buena noticia, y a la vez la trampa más común: *"no dijo nada"* y *"no hay nada"* no son lo mismo. Enlaza con B5.

## B2 · CWE-327 en marcha: el mismo candado para dos puertas (20 a 32 min)

Con la API en **MODO=inseguro**:

```bash
./montar_laboratorio.sh inseguro
./demo.sh hashes
```

**Salida real:**

```
-- dos cuentas DISTINTAS con la MISMA clave:
{"algoritmo":"md5 sin sal","hash":"974614b015e29e7cad3e3c9e12bc3e4d","usuario":"ana.ramirez"}
{"algoritmo":"md5 sin sal","hash":"974614b015e29e7cad3e3c9e12bc3e4d","usuario":"luis.mendoza"}
```

**Los dos hash son idénticos, carácter por carácter.** Pregunta: *"Si te robas esta base de datos, ¿qué sabes sin romper nada?"* Respuesta: **quién comparte contraseña con quién**. Agrupando por hash sale el mapa completo, y basta adivinar una clave para entrar a todas las cuentas de ese grupo. Eso es lo que la **sal** evita.

Ahora el mismo comando en **MODO=seguro**:

```bash
./montar_laboratorio.sh seguro
./demo.sh hashes
```

**Salida real:**

```
{"algoritmo":"pbkdf2-hmac-sha256, 210000 iteraciones, sal de 16 bytes",
 "hash":"5d5e7a4ea5d6a0dd014b5df53033700bb5f0abead41a013b4edf27f06fa7f338","usuario":"ana.ramirez"}
{"algoritmo":"pbkdf2-hmac-sha256, 210000 iteraciones, sal de 16 bytes",
 "hash":"dd3cfeb5a8006c13c8543f6d45607c7516bb308d3f517a060d1438883613f935","usuario":"luis.mendoza"}
```

**Misma clave, hash distinto.** La sal lo cambia todo. Y el `algoritmo` dice `210000 iteraciones`: eso es la **lentitud a propósito**, lo que hace que un diccionario deje de ser barato.

El sello del documento, en los dos modos:

```bash
./demo.sh sello
# inseguro: {"algoritmo":"sha1","sello":"3b1f532aa4ad7f4cf2bf7a58d7b57f651edbae03"}          (40 hex)
# seguro:   {"algoritmo":"sha256","sello":"25247dc18b420aadebe0c4cfc5d27c1cb461c151de858b5b385fbb3654dbf38b"}  (64 hex)
```

**La longitud delata el algoritmo.** 40 caracteres hex = SHA-1 = 160 bits. Es el truco de revisión más rápido que existe: si ves un "sello de integridad" de 40 caracteres, ya sabes que no sirve como prueba de integridad desde 2017 (ataque *SHAttered*: dos PDF distintos con el mismo SHA-1).

**Lo que no se debe decir.** MD5 y SHA-1 **no** están "rotos para todo". Siguen valiendo para detectar corrupción accidental de un archivo (un *checksum* de descarga). Están rotos para **resistir a un adversario**. Esa distinción vale puntos en el parcial.

## B3 · CWE-330 en marcha: el azar que no es azar (32 a 40 min)

En **MODO=inseguro**:

```bash
./demo.sh aleatorio
```

**Salida real (tres de las seis llamadas):**

```
{"generador":"math/rand (semilla = hora)","longitud":6,"token":"329570", …}
{"generador":"math/rand (semilla = hora)","longitud":6,"token":"329570", …}
{"generador":"math/rand (semilla = hora)","longitud":6,"token":"329570", …}
```

**El mismo código, tres veces.** No es casualidad y no es un error del programa: la semilla es `time.Now().Unix()`, que **solo cambia cada segundo**. Todas las llamadas del mismo segundo dan el mismo código.

Pregunta de predicción: *"El código tiene 6 dígitos: un millón de combinaciones. ¿Cuántas tiene que probar alguien que sabe que el código se pidió en el último minuto?"*

La prueba de tabla lo contesta con número (`./demo.sh pruebas`):

```
--- PASS: TestMathRandTieneEspacioDeBusquedaDiminuto
    main_test.go: 60 semillas consecutivas -> 60 tokens distintos (espacio nominal: 1000000)
```

**Sesenta, no un millón.** El espacio real no lo fija la longitud del código: lo fija **la entropía de la semilla**. Un millón de combinaciones con 60 semillas posibles son 60 combinaciones.

En **MODO=seguro**:

```
{"generador":"crypto/rand","longitud":64,"token":"8be0c0b2e5c290030a255912b8b4d7a7ab7aa351e972dd38fe9db1c1d4cdbf3e", …}
{"generador":"crypto/rand","longitud":64,"token":"b25a07b2f37dbbc5907cc9452377988ffb57cb009f39dea8fe2698bbbf8b917c", …}
{"generador":"crypto/rand","longitud":64,"token":"3f1c2940c3554337a9179ece66dc2d6ecad1cfa5a2a979fea0e507699e05aec8", …}
```

Y la prueba `TestCryptoRandNoSeRepite` saca 200 tokens seguidos sin una sola repetición.

**El diagnóstico de una línea:** `math/rand` es para simulaciones; `crypto/rand` es para secretos. Si el valor protege algo —un código, un token, una sal, un identificador de sesión— va en `crypto/rand`, siempre, sin excepción.

## B4 · CWE-78: cuando el dato se vuelve comando (40 a 48 min)

En **MODO=inseguro**:

```bash
./demo.sh respaldo
```

**Salida real:**

```
-- etiqueta valida:
{"comando":"echo respaldo-becas-2026-$(date +%Y%m%d).tar.gz",
 "error":"exec: \"sh\": executable file not found in $PATH",
 "nota":"el defecto está en cómo se arma el comando, no en que falle"}

-- etiqueta con un metacaracter de shell:
{"comando":"echo respaldo-becas;otra-$(date +%Y%m%d).tar.gz",
 "error":"exec: \"sh\": executable file not found in $PATH", …}
```

**Mira el campo `comando` de la segunda respuesta.** El `;` que escribió el usuario está **dentro de la cadena** que se le iba a entregar a `sh -c`. Para `sh`, `;` no es texto: es *"aquí termina un comando y empieza otro"*. El dato dejó de ser dato.

Y la honestidad obligatoria: **falla**, porque la imagen `distroless` no trae `/bin/sh`. Pregunta al grupo: *"¿Está arreglado?"*

**No.** Está **contenido**. El defecto sigue ahí y `gosec` lo marca igual (G204, línea 83). Si mañana alguien cambia la imagen base a `alpine` para "poder depurar dentro del contenedor", el defecto se vuelve explotable sin que nadie haya tocado el código. Eso es exactamente **defensa en profundidad**: una capa que compra tiempo, no una corrección.

En **MODO=seguro**:

```
-- etiqueta valida:
{"comando":"(sin intérprete: nombre armado en Go)","nombre":"respaldo-becas-2026-20261209.tar.gz"}

-- etiqueta con un metacaracter de shell:
{"error":"etiqueta inválida: solo letras, dígitos, '-' y '_' (máximo 40)", …}
```

**Dos defensas, en este orden:**

1. **No hay intérprete.** El nombre se arma en Go. Sin `sh` no hay metacaracteres que interpretar: el problema desaparece de raíz, no se mitiga.
2. **Lista blanca** (`^[A-Za-z0-9_-]{1,40}$`). Se declara lo que **sí** se acepta, no lo que se prohíbe. Una lista negra de caracteres peligrosos siempre se queda corta.

**La regla para llevarse:** si de verdad hace falta lanzar un proceso, se usa `exec.Command(programa, arg1, arg2)` con **argv fijo** — cada argumento por separado, que el sistema operativo entrega sin interpretar — y **nunca** `sh -c` con una cadena construida. Escapar comillas a mano no funciona de forma fiable: no lo intentes.

## B5 · La tubería completa (48 a 56 min)

```bash
./tuberia.sh seguro
```

**Salida real (recortada al resumen):**

```
  ETAPA: 1. gofmt (formato)                        >> SIN HALLAZGOS (salida 0)
  ETAPA: 2. go vet (correccion basica)             >> SIN HALLAZGOS (salida 0)
  ETAPA: 3. staticcheck (malas practicas)          >> SIN HALLAZGOS (salida 0)
  ETAPA: 4. go test (pruebas unitarias)
ok  	escuela/s21	0.611s
?   	escuela/s21/inseguro	[no test files]
?   	escuela/s21/seguro	[no test files]
                                                   >> SIN HALLAZGOS (salida 0)
  ETAPA: 5a. gosec sobre seguro/ (SAST)            >> SIN HALLAZGOS (salida 0)
  ETAPA: 6. govulncheck (dependencias)
No vulnerabilities found.
                                                   >> SIN HALLAZGOS (salida 0)

================================================================
  RESUMEN DE LA TUBERIA
================================================================
  Etapas sin hallazgos: 6
  Etapas con hallazgos: 0

  RESULTADO: TUBERIA VERDE. El artefacto se puede publicar.
```

Código de salida: **0**.

```bash
./tuberia.sh inseguro
```

Las etapas 1 a 4 y 6 pasan igual; la **5b** rompe:

```
  ETAPA: 5b. gosec sobre inseguro/ (SAST)
  … (el JSON con los 6 hallazgos) …
  >> 5b. gosec sobre inseguro/ (SAST): HALLAZGOS (salida 1)

  Etapas sin hallazgos: 5
  Etapas con hallazgos: 1
  Etapas que rompen la tuberia: 5b. gosec sobre inseguro/ (SAST)

  RESULTADO: TUBERIA ROTA. No se publica nada.
```

Código de salida: **1**. Eso es lo único que un servidor de CI necesita saber.

**El reporte en JSON** queda en `informes/gosec-inseguro.json` y empieza así (salida real):

```json
{
	"Golang errors": {},
	"Issues": [
		{
			"severity": "HIGH",
			"confidence": "MEDIUM",
			"cwe": { "id": "338", "url": "https://cwe.mitre.org/data/definitions/338.html" },
			"rule_id": "G404",
			"details": "Use of weak random number generator (math/rand or math/rand/v2 instead of crypto/rand)",
			"file": "/codigo/inseguro/inseguro.go",
			"line": "64",
			"column": "12",
			"nosec": false,
			"suppressions": null
		},
```

**Dato verificado que vale decir:** cuando `gosec` **no** encuentra nada, **no escribe el archivo**. Después de correr la tubería en modo seguro, `informes/` contiene solo `gosec-inseguro.json`. Si tu CI publica "el reporte" como evidencia, ese archivo ausente no significa "no corrió": significa "corrió y salió limpio". Hay que saberlo para no interpretar mal la evidencia.

**Las cuatro observaciones del bloque:**

1. **El orden importa.** Las etapas baratas van primero (`gofmt`, `go vet`: segundos) y las caras después (`go test`, `govulncheck`: minutos). Si el formato está mal, no tiene sentido gastar tres minutos en escanear dependencias.
2. **`staticcheck` NO encontró ninguna de las tres debilidades.** Está limpio sobre `inseguro/`. No es un fallo suyo: `staticcheck` busca **errores de corrección**, no de seguridad. Usar la herramienta equivocada y concluir "no hay nada" es el error de esta sesión.
3. **`govulncheck` tampoco**, y por la misma razón: este proyecto **no tiene dependencias externas**. `govulncheck` revisa la *lista de materiales*, no el código propio. En la S18 sí encontró cosas, porque ahí había dependencias.
4. **Las versiones están fijas** en `herramientas/Dockerfile` (`GOSEC=v2.22.9`, etc.). Una tubería con `@latest` da resultados distintos cada semana y deja de ser evidencia reproducible.

### Un hallazgo real que salió al construir este laboratorio

Vale contarlo porque es la vida real de un SAST. En la primera versión, `main_test.go` comparaba dos llamadas para demostrar que el token seguro no se repite:

```go
if motor.TokenRecuperacion(42) == motor.TokenRecuperacion(42) { … }
```

`staticcheck` lo marcó:

```
main_test.go:183:5: identical expressions on the left and right side of the '==' operator (SA4000)
```

**Tenía razón sintácticamente y estaba equivocado en el fondo:** las dos llamadas sí devuelven valores distintos, porque esa es la propiedad que se está probando. La corrección no fue silenciar la regla, fue guardar cada llamada en su variable: el código quedó más claro **y** la tubería quedó verde. Moraleja para el grupo: ante un hallazgo hay tres caminos —**corregir**, **reescribir para que se entienda**, o **suprimir con justificación escrita** (`//nolint` o `#nosec`, con el motivo al lado). El cuarto camino, apagar la regla para todo el proyecto, es el que se paga caro.

## B6 · DAST con ZAP: el otro punto ciego (si sobra tiempo, o en la tarea)

El escáner dinámico no ve el código: ve lo que la aplicación **responde**. Con la API en marcha:

```bash
./demo.sh dast
```

ZAP corre **dentro de la red del contenedor `api`** (`network_mode: "service:api"`), así que su destino es `http://127.0.0.1:8080`: la API vista desde dentro. Nunca sale a Internet y no puede alcanzar otra máquina.

**Salida real (recortada):**

```
PASS: Source Code Disclosure [10099]
PASS: Weak Authentication Method [10105]
PASS: Absence of Anti-CSRF Tokens [10202]
PASS: Application Error Disclosure [90022]
PASS: Java Serialization Object [90002]
   … (65 reglas en PASS) …

WARN-NEW: X-Content-Type-Options Header Missing [10021] x 1
	http://127.0.0.1:8080/salud (200 OK)
WARN-NEW: Storable and Cacheable Content [10049] x 2
	http://127.0.0.1:8080/robots.txt (404 Not Found)
	http://127.0.0.1:8080/salud (200 OK)
WARN-NEW: Cross-Origin-Resource-Policy Header Missing or Invalid [90004] x 1
	http://127.0.0.1:8080/salud (200 OK)

FAIL-NEW: 0	FAIL-INPROG: 0	WARN-NEW: 3	WARN-INPROG: 0	INFO: 0	IGNORE: 0	PASS: 65

Automation plan warnings:
	Job spider error accessing URL http://127.0.0.1:8080/ status code returned : 404 expected 200
```

**Esto es el bloque más importante de la sesión, y hay que decirlo despacio:**

1. **ZAP encontró 3 cosas que `gosec` no puede ver**: tres cabeceras de seguridad ausentes (`X-Content-Type-Options`, `Cross-Origin-Resource-Policy`) y respuestas almacenables en caché. Son hallazgos de **CWE-16** (configuración), los mismos de la S18. Un analizador estático no los ve porque **no están en el código**: están en lo que el servidor responde.

2. **ZAP no encontró NINGUNA de las tres debilidades de hoy.** Cero. `FAIL-NEW: 0`. Y no es un fallo de ZAP: el MD5 no se asoma por HTTP, la semilla de `math/rand` no se anuncia en ninguna cabecera, y el comando del respaldo no se refleja de forma que un escáner genérico lo reconozca. **Ese es su punto ciego, por definición.**

3. **El aviso del *spider*** (`status code returned : 404 expected 200` sobre `/`) es real y vale explicarlo: la API no tiene raíz, solo `/salud` y `/api/...`. ZAP esperaba una página de inicio para empezar a recorrer el sitio. En una API sin interfaz web, el escaneo de línea base **alcanza muy poco** si no se le da un mapa (un OpenAPI, o una lista de rutas). Un DAST mal configurado da "0 hallazgos" y la gente lo lee como "está limpio".

**La tabla que cierra la sesión** (pídela al grupo antes de proyectarla):

| Debilidad | `gosec` (SAST) | ZAP (DAST) | `govulncheck` (SCA) |
| --- | --- | --- | --- |
| CWE-327 MD5 / SHA-1 | **sí**, con línea | no | no |
| CWE-330 `math/rand` | **sí**, con línea | no | no |
| CWE-78 `sh -c` | **sí**, con línea | no | no |
| CWE-16 cabeceras ausentes | no | **sí** | no |
| Dependencia vulnerable | no | no | **sí** |
| IDOR / autorización por objeto (S12, S13) | no | no (salvo configurando dos sesiones) | no |

**La conclusión de la sesión, en una frase:** SAST, DAST y SCA **no se eligen, se suman**, y arriba de las tres sigue haciendo falta una persona que lea el código. La última fila de la tabla es la que justifica el resto del curso.

---

# Parte 3 · Ticket de salida (56 a 60 min)

En papel, sin consultar nada, tres preguntas:

1. `gosec` reportó `G404 (CWE-338)`. El curso maneja **CWE-330**. ¿Está mal la herramienta? Justifica en dos renglones.
2. El motor inseguro **falla** al generar el respaldo porque la imagen no tiene `sh`. ¿El defecto está corregido? ¿Por qué?
3. `staticcheck` salió limpio sobre `inseguro/`. ¿Qué conclusión **no** se puede sacar de eso?

**Respuestas esperadas:** (1) No está mal: CWE-338 es hija de CWE-330; la herramienta sugiere, la persona decide y justifica. (2) No: está contenido por defensa en profundidad; el código sigue armando mal el comando y cambiar la imagen base lo volvería explotable. (3) Que no haya vulnerabilidades: `staticcheck` no es un analizador de seguridad, así que su silencio no dice nada sobre seguridad.

---

# Parte 4 · Tarea

**Evidencia del plan:** *"Tubería de integración continua con etapas de seguridad y reporte de hallazgos."*
**Entrega:** domingo **13 de diciembre de 2026**, 23:59, en el grupo de la materia. Un PDF más el archivo JSON.

**Qué entregar:**

1. **Reporte de hallazgos consolidado.** Los 6 hallazgos de `gosec` reducidos a **3 debilidades** (explicando por qué 6 se vuelven 3), cada una con: CWE **elegido y justificado por ti** (no el que sugiere la herramienta), archivo y línea, severidad propia con CVSS v3.1 (usa `calcular_cvss.py` de la S20), corrección concreta en ese código, y cómo comprobarías que la corrección sirvió.
2. **La tubería corrida en los dos objetivos**, con captura de los dos códigos de salida y del resumen.
3. **Un cuarto hallazgo propio.** Agrega al paquete `inseguro/` **una** debilidad más de las vistas en el curso, que `gosec` detecte, y documéntala igual. Sugerencias: `G101` (credencial en el código, CWE-798), `G107` (URL variable en una petición, enlaza con el SSRF de la S19), `G301`/`G306` (permisos de archivo). **Las pruebas deben seguir en verde.**
4. **Media cuartilla:** ¿qué debilidad de las sesiones S16 a S20 **no** habría encontrado ninguna de las tres herramientas de hoy, y por qué? (Pista: el IDOR y la autorización por objeto.)

**Rúbrica (100 puntos):**

| Criterio | Puntos |
| --- | --- |
| Reporte consolidado: 6 → 3, bien argumentado | 20 |
| CWE elegido y **justificado** por el alumno, no copiado de la herramienta | 15 |
| Archivo, línea y corrección concreta de las tres | 20 |
| CVSS propio, con el vector escrito | 10 |
| Tubería corrida en los dos objetivos, con los códigos de salida | 15 |
| Cuarto hallazgo propio, detectado por `gosec`, con las pruebas en verde | 15 |
| Media cuartilla sobre los puntos ciegos | 5 |

**Penalizaciones:** entregar el CWE que sugiere `gosec` sin justificarlo, −10. Decir que el motor inseguro "está arreglado porque falla", −10. Reportar 6 debilidades en vez de 3, −5.

---

# Parte 5 · Errores frecuentes y qué decir

| Error del alumno | Qué contestar |
| --- | --- |
| "gosec dice CWE-338, entonces el curso está mal" | Ni uno ni otro: CWE-338 es **hija** de CWE-330. La herramienta sugiere; tú decides y justificas. |
| "Son 6 vulnerabilidades" | Son **3**, vistas por 6 reglas. MD5 y SHA-1 se cuentan por importación y por uso. Consolidar es parte del trabajo. |
| "Ya está arreglado, el respaldo falla" | Está **contenido**, no corregido. Cambia la imagen base y vuelve a ser explotable. |
| "staticcheck no encontró nada, el código está bien" | `staticcheck` no busca seguridad. Herramienta equivocada, conclusión inválida. |
| "govulncheck no encontró nada, no hay dependencias vulnerables" | Correcto, **porque no hay dependencias**. Revisa la lista de materiales, no el código propio. |
| "Le pongo `#nosec` y ya pasa la tubería" | Suprimir es legítimo **con justificación escrita al lado**. Sin motivo, es esconder el defecto y queda en el historial de Git con tu nombre. |
| "Mejor uso `@latest` para tener lo último" | Entonces tu tubería da un resultado distinto cada semana y deja de ser evidencia. Versiones fijas. |
| "Con SHA-256 ya puedo guardar contraseñas" | **No.** SHA-256 también es rápido. Para contraseñas: PBKDF2, bcrypt, scrypt o Argon2id, con sal y muchas iteraciones. |
| "El token de 6 dígitos es débil porque es corto" | Es débil porque la **semilla** es predecible. Con `crypto/rand`, 6 dígitos siguen siendo pocos, pero el problema de hoy es la semilla. |

---

# Parte 6 · Reactivos para el 3er Parcial (16 de diciembre)

1. `gosec` reporta `G401 (CWE-328)` sobre `md5.Sum`. ¿Qué CWE del curso le corresponde y por qué la herramienta sugiere otro?
2. Explica por qué 6 hallazgos de `gosec` se consolidan en 3 debilidades en este laboratorio.
3. ¿Cuál de estas tres herramientas encontraría un IDOR y por qué: `gosec`, ZAP o `govulncheck`? (Respuesta: ninguna de forma fiable.)
4. Un compañero cambia `math/rand` por `crypto/rand` pero deja el token en 6 dígitos. ¿Resolvió CWE-330? ¿Queda algún problema?
5. Ordena estas etapas de una tubería y justifica el orden: `go test`, `gofmt`, `govulncheck`, `gosec`.
6. ¿Por qué el laboratorio separa `inseguro/` y `seguro/` en dos paquetes en lugar de usar un `if` en un solo archivo?
7. La tubería sale en verde. ¿Puedes afirmar que el servicio es seguro? Justifica.

---

# Parte 7 · Enlace con el curso

- **Viene de la S18** (escaneo con ZAP, Nmap y dependencias): ahí las herramientas se corrían **a mano**; aquí se vuelven **una etapa automática** que rompe la construcción. Es el paso de "auditar de vez en cuando" a "no poder publicar sin pasar".
- **Viene de la S20** (STRIDE y matriz de riesgo): el CVSS de la tarea se calcula con el mismo `calcular_cvss.py`. El reporte de hoy alimenta la matriz de riesgo de allá.
- **Viene de la S19** (alcance y autorización): correr un escáner es una **prueba de intrusión**; sin alcance autorizado no se corre. El `dast` de este laboratorio tiene el destino fijo dentro de la red del contenedor precisamente por eso.
- **Va a la S22** (contingencia y repaso de U4–U5): lo que la tubería **no** atrapa es lo que termina en un incidente. La S22 arranca justo ahí.
- **Al 3er Parcial** (16 de diciembre): entra la unidad 5 completa. De esta sesión, los reactivos de la Parte 6 y la distinción SAST / DAST / SCA con sus puntos ciegos.

---

## Limpieza al terminar

```bash
docker compose down --rmi local
docker ps          # no debe quedar ningun contenedor del laboratorio
docker images      # no deben quedar lab-s21 ni lab-s21-herramientas
```

La imagen de ZAP (`ghcr.io/zaproxy/zaproxy:stable`, ~1,4 GB) **no** se borra con `--rmi local` porque no se construyó aquí. Si quieres recuperar el espacio y no vas a repetir la S18: `docker rmi ghcr.io/zaproxy/zaproxy:stable`.
