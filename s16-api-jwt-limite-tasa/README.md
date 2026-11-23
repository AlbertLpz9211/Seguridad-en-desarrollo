# S16 · Laboratorio: API con tokens y limitación de tasa (CWE-307 y CWE-287)

**Universidad Nueva Galicia** · Seguridad en Desarrollo de Software · DSING007 · Grupo IDSE4A · Aula 21
Docente: Mtro. Alberto López García
Sesión 16 · lunes 23 de noviembre de 2026 · 13:00–15:00 (2 h)
Tema oficial: **4.2 Seguridad en interfaces de programación de aplicaciones: OAuth 2.0, tokens web y limitación de tasa.**

Es un laboratorio de pruebas (sandbox) con un solo contenedor Docker: una API en Go, documentada con OpenAPI, que entrega **calificaciones** a quien presente un token JWT válido. El mismo binario cambia de versión con la variable `MODO`: hay una versión **insegura** y otra **segura**.

| `MODO` | `POST /login` | Verificación del token | Resultado |
| --- | --- | --- | --- |
| `inseguro` (por defecto) | Intentos ilimitados | Verificador hecho a mano: acepta `alg:none`, no revisa `exp` y compara la firma con `==` | **CWE-307** y **CWE-287** |
| `seguro` | Limitador por cuenta (5 intentos, luego 1 cada 12 s) y por IP (20, luego 1 cada 3 s) → `429` | `golang-jwt/jwt/v5` con lista de permitidos `HS256`, `exp` obligatorio, emisor y audiencia | Inmune a las dos demostraciones |

> **Cómo usar esta guía en clase:** cada archivo del laboratorio está **completo y comentado línea por línea** (versión con todos los archivos explicados parte por parte: página de Notion «Laboratorio práctico · S16 API con tokens y limitación de tasa»). Proyéctalo y lee los comentarios en voz alta: dicen el **qué** y el **porqué** de cada paso.

> ⚠️ **Recuadro legal y ético (leer en voz alta al abrir la sesión).**
> Este laboratorio es **deliberadamente vulnerable** y existe solo para comprender la mecánica del fallo y su corrección en un entorno **local y aislado**. El puerto se publica **únicamente en `127.0.0.1`**, y los scripts de ataque tienen el destino **fijo** en `127.0.0.1`. Hacer fuerza bruta contra un login ajeno, o presentar tokens forjados a un sistema de terceros (o de la Universidad), es un **delito federal** (Código Penal Federal, arts. 211 bis 1 a 211 bis 7). **Sin autorización escrita, no se prueba.**

> ✅ **Verificado** el 23 de noviembre de 2026 con Docker 29.6.2, imagen `golang:1.26`, `golang-jwt/jwt/v5` v5.3.1, `golang.org/x/time` v0.16.0 y `golang.org/x/crypto` v0.59.0 sobre macOS arm64. `go test` da **10/10 PASS**. Todas las salidas de esta guía son reales. Las dependencias están **vendorizadas**, así que la imagen se construye sin Internet.

---

## Ficha de las dos debilidades

| Campo | CWE-307 | CWE-287 |
| --- | --- | --- |
| Nombre MITRE | Improper Restriction of Excessive Authentication Attempts | Improper Authentication |
| OWASP Top 10:2025 | **A07** Authentication Failures | **A07** Authentication Failures |
| OWASP API Top 10:2023 | API2 Broken Authentication · API4 Unrestricted Resource Consumption | API2 Broken Authentication |
| Causa raíz (no el síntoma) | `/login` evalúa cada contraseña que llega, sin contar intentos ni imponer ritmo | El servidor deja que **el token** elija cómo se verifica (`alg`) y nunca revisa `exp`, `iss` ni `aud` |
| Síntoma visible | Alguien «adivinó» la contraseña de Bruno | Un alumno ve las calificaciones de todo el grupo |
| Tríada CIA | **C** (cuenta tomada) · **D** (el login se satura) | **C** (lectura ajena) · **I** (actuar como docente) |
| Mitigación en Go | `golang.org/x/time/rate` por cuenta y por IP, `429` y `Retry-After` | `jwt.ParseWithClaims` con `WithValidMethods`, `WithExpirationRequired`, `WithIssuer`, `WithAudience` |
| Detección | DAST: ZAP o fuzzers ven `401` sin fin y nunca `429` (S18) | Revisión de código: un verificador JWT propio es la alerta. SAST con `gosec` no lo detecta |

---

# Parte 0 · Montaje del laboratorio

## 0.1 Prerrequisitos

- **Docker** con el daemon activo (`docker info` responde).
- **`curl`** (viene con macOS, Linux y Windows 10+).
- Opcional: **Go 1.26+**, para correr las pruebas fuera de Docker.

## 0.2 Qué es cada archivo

```txt
s16-api-jwt-limite-tasa/
├── docker-compose.yml        # Enciende la API en 127.0.0.1:8086
├── montar_laboratorio.sh     # Atajo: construye, enciende y verifica
├── fuerza_bruta.sh           # Demo CWE-307: prueba diccionario.txt contra /login
├── forjar_token.sh           # Demo CWE-287: arma un JWT con "alg":"none" (sin firma)
├── diccionario.txt           # 20 contrasenas comunes
└── api/
    ├── Dockerfile            # Compila (corre las pruebas primero) y empaqueta en distroless
    ├── go.mod / go.sum       # Dependencias fijadas y sus huellas
    ├── main.go               # La API con las dos versiones (aquí viven los CWE)
    ├── main_test.go          # 10 pruebas httptest: el fallo existe / el fallo desaparece
    ├── openapi.yaml          # El contrato de la API
    └── vendor/               # Copia local de las librerías (aula sin red)
```

> Orden de lectura en clase: **1)** `main.go`: `login` y luego `autenticar`; **2)** los dos scripts; **3)** `main_test.go`.

## 0.3 Levantar y verificar (salida real)

```bash
$ ./montar_laboratorio.sh inseguro
>> Salud:
{"estado":"ok","modo":"inseguro"}
>> Verificacion de aislamiento (debe decir 127.0.0.1):
SERVICE   PORTS
api       127.0.0.1:8086->8080/tcp
```

Debe aparecer `127.0.0.1:`. Si aparece `0.0.0.0:`, la API queda expuesta a la red: `docker compose down` y revisa el compose.

> El puerto es el **8086** y no el 8080, para no chocar con el laboratorio de CWE-89 ni con otros servicios.

---

# Parte 1 · Encuadre (0–10 min)

> 🎯 Una API no se protege con «tener login». Se protege con dos preguntas que el servidor debe contestar **él mismo**, sin creerle al cliente: **¿cuántas veces me has preguntado?** (CWE-307) y **¿quién firmó esto y sigue vigente?** (CWE-287). Hoy rompemos las dos respuestas y las arreglamos sin cambiar el flujo legítimo.

### Vocabulario en un minuto (escribirlo en el pizarrón)

| Palabra | Qué es, en simple |
| --- | --- |
| **Token / pase** | Texto que el servidor te da al hacer login y que presentas en cada petición, en lugar de mandar la contraseña cada vez. Como la pulsera de un evento. |
| **JWT** | Formato estándar de pase: tres pedazos separados por puntos, `cabecera.reclamos.firma`. |
| **Reclamos (claims)** | Lo escrito dentro del pase: quién eres (`sub`), tu rol, quién lo emitió (`iss`), para quién es (`aud`) y cuándo caduca (`exp`). |
| **Firma (HMAC)** | Sello calculado con un **secreto que solo conoce el servidor**. Si cambias una letra del pase, el sello deja de coincidir. |
| **Bearer** | «El portador»: quien traiga este pase, entra. Por eso robar el pase basta. |
| **401 / 403 / 429** | 401 = «no sé quién eres» · 403 = «sé quién eres, pero no puedes» · 429 = «vas demasiado rápido, espera». |
| **Cubeta de fichas** | Cada intento gasta una ficha; las fichas se reponen poco a poco. Sin fichas, esperas. |

### Mapa minuto a minuto

| Min | Bloque | Quién trabaja |
| --- | --- | --- |
| 0–10 | Encuadre, recuadro legal y arranque del laboratorio | Docente |
| 10–25 | **B1** Anatomía: login, token, decodificar el JWT | Docente y grupo |
| 25–50 | **B2** CWE-307: fuerza bruta contra `/login` | Docente; predicción del grupo |
| 50–75 | **B3** CWE-287: token forjado con `alg:none` | Docente; predicción del grupo |
| 75–100 | **B4** El arreglo: `MODO=seguro` y los mismos ataques | Docente y grupo |
| 100–120 | Trabajo en parejas, ticket de salida y tarea | **Alumnos** |

**Si el tiempo se aprieta, se recorta en este orden (decidido de antemano):** primero se lee `TestCWE307_Seguro_LimitePorIPFrenaRotacionDeUsuarios` en lugar de demostrarlo; después B1 baja a 10 min (solo se decodifica el token). **B4 no se sacrifica.**

---

# Parte 2 · Bloques de clase (salidas verificadas)

## B1 · Anatomía de la API (10–25 min)

Login legítimo:

```bash
$ curl -s -X POST http://127.0.0.1:8086/login -H 'Content-Type: application/json' \
    -d '{"usuario":"ana","contrasena":"Ana#Segura-2026!"}'
{"expira_en_segundos":900,"token":"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJyb2wiOiJhbHVtbm8iLCJpc3MiOiJhcGktZXNjdWVsYSIsInN1YiI6ImFuYSIsImF1ZCI6WyJhcGktY2FsaWZpY2FjaW9uZXMiXSwiZXhwIjoxNzk1NDYxMzk0LCJpYXQiOjE3OTU0NjA0OTR9.Rgx6mJK1KIITcR3aIfdhHSFLRY8gmC58_ByYnOIbin8"}
```

**Un JWT no está cifrado: solo está codificado.** Las dos primeras partes se leen con base64url:

```txt
cabecera  -> {"alg":"HS256","typ":"JWT"}
reclamos  -> {"rol":"alumno","iss":"api-escuela","sub":"ana","aud":["api-calificaciones"],"exp":1795461394,"iat":1795460494}
firma     -> Rgx6mJK1KIITcR3aIfdhHSFLRY8gmC58_ByYnOIbin8   (HMAC-SHA256 de las dos anteriores con el secreto)
```

Proyectar en jwt.io **solo un token del laboratorio**, nunca uno real: pegar un token en una web de terceros es entregarlo.

Ruta protegida:

```bash
$ curl -s http://127.0.0.1:8086/calificaciones -H "Authorization: Bearer $TOKEN_ANA"
{"calificaciones":[{"alumno":"ana","materia":"Seguridad en Desarrollo de Software","nota":9.5},{"alumno":"ana","materia":"Desarrollo Web Back-End","nota":9.1}],"rol":"alumno","usuario":"ana"}

$ curl -s http://127.0.0.1:8086/calificaciones
{"error":"falta el token"}
```

Fíjate en que el login responde **igual** si el usuario no existe que si la contraseña está mal. No da pistas sobre qué cuentas existen:

```bash
{"usuario":"ana","contrasena":"x"}  -> {"error":"credenciales invalidas"}
{"usuario":"zoe","contrasena":"x"}  -> {"error":"credenciales invalidas"}
```

> **Comprobación de 60 s:** «Si el JWT no está cifrado, ¿qué impide que yo edite `"rol":"alumno"` y ponga `"docente"`?» **Esperado:** la **firma**. Al cambiar un byte de los reclamos, la firma deja de coincidir, y sin el secreto no puedo recalcularla. *Retén esta respuesta: en B3 la rompemos.*

## B2 · CWE-307: fuerza bruta contra `/login` (25–50 min)

**El código (rama insegura de `login`):** no hay **nada** entre leer el JSON y comparar la contraseña.

```go
// ================== VERSION INSEGURA (CWE-307) ==================
// En MODO=inseguro no hay NADA antes de esta linea: cada peticion llega
// directo a comparar la contrasena, sin limite de intentos ni de ritmo.
u, existe := s.usuarios[nombre]
...
errClave := bcrypt.CompareHashAndPassword(hash, []byte(c.Contrasena))
```

**Pregunta de predicción (antes de ejecutar):** «Las contraseñas están con bcrypt, que es lento a propósito. ¿Eso detiene la fuerza bruta?» Cuenta las manos y anótalas.

```bash
$ ./fuerza_bruta.sh bruno
 1  123456         -> 401
 2  password       -> 401
 ...
17  qwerty         -> 401
18  qwerty123      -> 200
>> CONTRASENA ENCONTRADA para 'bruno': qwerty123  (intento 18)
./fuerza_bruta.sh bruno  ... 2.344 total
```

**18 intentos en 2.3 segundos.** bcrypt encarece cada intento (unos 100 ms con curl incluido), pero **no los limita**. Con un diccionario de 10 000 contraseñas son unos 20 minutos. El hash protege la **base de datos robada**; no protege el **login en línea**. Son dos amenazas distintas.

> **Si dicen «la culpa es de Bruno por usar `qwerty123`»:** es cierto a medias. La política de contraseñas (S7) reduce la probabilidad, pero siempre habrá un usuario débil. CWE-307 es un defecto **del servidor**: cada intento le sale gratis al atacante.

## B3 · CWE-287: token forjado con `alg:none` (50–75 min)

**El código (verificador inseguro hecho a mano):**

```go
// FALLO 1: el algoritmo lo decide EL TOKEN, es decir, el atacante.
switch cabecera.Alg {
case "none":
	// <-- aqui se salta la verificacion de firma por completo
case "HS256":
	// FALLO 3: comparar con == no es de tiempo constante (filtra por tiempo).
	if partes[2] != firmaEsperada { ... }
}
// FALLO 2: nunca se revisa rc.ExpiresAt, ni el emisor, ni la audiencia.
```

**Pregunta de predicción:** «Bruno es alumno. Si arma un token **sin firma** que dice `"rol":"docente"`, ¿qué responde el servidor: 401, 403 o 200?»

```bash
$ ./forjar_token.sh bruno docente
eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJicnVubyIsInJvbCI6ImRvY2VudGUiLCJleHAiOjQxMDI0NDQ4MDB9.

$ curl -s http://127.0.0.1:8086/calificaciones -H "Authorization: Bearer $(./forjar_token.sh bruno docente)"
{"calificaciones":[{"alumno":"ana",...,"nota":9.5},{"alumno":"ana",...,"nota":9.1},
 {"alumno":"bruno",...,"nota":6.8},{"alumno":"bruno",...,"nota":7.4}],"rol":"docente","usuario":"bruno"}
```

**200, y Bruno ve las calificaciones de todo el grupo.** Observa el **punto final** del token: la tercera parte está vacía porque no hay firma. Fue la respuesta de B1 («la firma lo impide») la que se rompió: **el servidor dejó que el atacante decidiera si había firma o no.**

El FALLO 2 (`exp` ignorado) se demuestra con la prueba, porque un token caducado firmado con el secreto del laboratorio no se arma a mano en clase:

```bash
$ cd api && go test -run 'Expirado' -v .
--- PASS: TestCWE287_Inseguro_AceptaTokenExpirado (0.30s)
--- PASS: TestCWE287_Seguro_RechazaTokenExpirado (0.30s)
```

En `inseguro`, un token **caducado hace un año** sigue abriendo la puerta: robar un token una vez basta para siempre.

> **Si preguntan «¿esto pasa en la vida real?»:** sí. En 2015 se documentó que varias librerías JWT aceptaban `alg:none` o se dejaban engañar cambiando `RS256` por `HS256` (*algorithm confusion*). Por eso la regla es **lista de permitidos de algoritmos en el servidor**. Si alguien quiere el caso completo con fuente primaria, es material para un IND-3; no se cuenta la anécdota en clase.

## B4 · El arreglo (75–100 min)

Cambiamos una sola variable y repetimos **exactamente** los mismos ataques:

```bash
$ MODO=seguro docker compose up -d
$ curl -s http://127.0.0.1:8086/salud
{"estado":"ok","modo":"seguro"}
```

**CWE-307 mitigado.** Al sexto intento el servidor responde `429` y deja de evaluar contraseñas:

```bash
$ ./fuerza_bruta.sh bruno
 1  123456         -> 401
 2  password       -> 401
 3  12345678       -> 401
 4  admin          -> 401
 5  escuela2026    -> 401
 6  bruno          -> 429
>> El servidor limito los intentos (429). Retry-After indica cuanto esperar.

# Aunque llegue la contrasena CORRECTA, durante el bloqueo tampoco pasa:
$ curl -s -i -X POST http://127.0.0.1:8086/login -H 'Content-Type: application/json' \
    -d '{"usuario":"bruno","contrasena":"qwerty123"}'
HTTP/1.1 429 Too Many Requests
Retry-After: 12
{"error":"demasiados intentos, espera e intenta de nuevo"}

# 13 segundos despues, Bruno (el legitimo) entra normal:
200
```

El código que lo hace:

```go
if !s.porIP.permitir(ipCliente(r)) || !s.porUsuario.permitir(nombre) {
	w.Header().Set("Retry-After", "12")
	log.Printf("login limitado: usuario=%q ip=%s", nombre, ipCliente(r))
	escribirJSON(w, http.StatusTooManyRequests, ...)
	return
}
```

- **Dos limitadores.** El de **cuenta** frena el diccionario contra Bruno. El de **IP** frena a quien rota usuarios con la misma contraseña (*password spraying*); lo cubre `TestCWE307_Seguro_LimitePorIPFrenaRotacionDeUsuarios`.
- **Ritmo, no bloqueo permanente.** Bloquear la cuenta para siempre al quinto fallo permite a cualquiera **dejar sin acceso** a Bruno con 5 peticiones, y eso es una denegación de servicio. La cubeta se rellena sola: 1 intento cada 12 s.
- **`ipCliente` no lee `X-Forwarded-For`.** Esa cabecera la escribe el cliente; si el servidor la creyera, el atacante pondría una IP distinta en cada intento.

**CWE-287 mitigado:**

```bash
$ curl -s http://127.0.0.1:8086/calificaciones -H "Authorization: Bearer $(./forjar_token.sh bruno docente)"
{"error":"token invalido"}
```

Y en la bitácora del servidor (`docker compose logs api`), con el detalle que **no** se le da al cliente:

```txt
login limitado: usuario="bruno" ip=172.23.0.1
token rechazado: token signature is invalid: signing method none is invalid
```

El código que lo hace:

```go
_, err := jwt.ParseWithClaims(token, rc,
	func(t *jwt.Token) (any, error) { return s.secreto, nil },
	jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Alg()}), // FALLO 1
	jwt.WithExpirationRequired(),                                // FALLO 2
	jwt.WithIssuer(emisor),
	jwt.WithAudience(audiencia),
	jwt.WithLeeway(30*time.Second),
)
// La libreria compara la firma con hmac.Equal (tiempo constante): FALLO 3.
```

El uso legítimo no se rompe:

```bash
# Ana en MODO=seguro: login -> token -> solo SUS calificaciones
{"calificaciones":[{"alumno":"ana",...,"nota":9.5},{"alumno":"ana",...,"nota":9.1}],"rol":"alumno","usuario":"ana"}
```

> ✅ **Comprobación de 60 segundos.** Mismo servidor, mismos usuarios, mismos scripts de ataque. En `seguro`, la fuerza bruta muere en el intento 6 y el token sin firma recibe `401`. Ana sigue entrando normal. **La lección:** el servidor decide el algoritmo y cuenta los intentos; el cliente no decide nada.

Toda la tabla de comportamiento, en una sola orden:

```bash
$ cd api && go test -v .
--- PASS: TestCWE307_Inseguro_FuerzaBrutaEncuentraLaContrasena (1.31s)
--- PASS: TestCWE307_Seguro_SextoIntentoRecibe429 (0.68s)
--- PASS: TestCWE307_Seguro_LimitePorIPFrenaRotacionDeUsuarios (1.81s)
--- PASS: TestCWE287_Inseguro_AceptaAlgNone (0.30s)
--- PASS: TestCWE287_Seguro_RechazaAlgNone (0.30s)
--- PASS: TestCWE287_Inseguro_AceptaTokenExpirado (0.30s)
--- PASS: TestCWE287_Seguro_RechazaTokenExpirado (0.30s)
--- PASS: TestCWE287_AmbosModos_RechazanFirmaConOtroSecreto (0.60s)
--- PASS: TestFlujoLegitimo_AlumnoSoloVeLoSuyo (0.76s)
--- PASS: TestSinToken_401 (0.30s)
ok  	escuela/api	7.013s
```

### Cápsula OAuth 2.0 (5 min, solo reconocimiento)

El plan nombra OAuth 2.0. Hoy queda a nivel de **reconocimiento**, y se dice en voz alta:

- **OAuth 2.0 autoriza; no autentica.** Sirve para que una aplicación obtenga un *access token* de un **servidor de autorización** (Google, Keycloak, Entra ID) **sin ver tu contraseña**. OpenID Connect (OIDC) añade encima la identidad, con el `id_token`.
- El flujo recomendado para aplicaciones web y móviles es **Authorization Code + PKCE** (RFC 9700, buenas prácticas de seguridad de OAuth 2.0). El flujo *implicit* y el *password grant* están desaconsejados.
- **Lo que vimos hoy aplica igual:** la API que recibe un access token JWT debe verificar firma, algoritmo permitido, `exp`, `iss` y `aud`. Es exactamente `verificarTokenSeguro`, solo que la clave pública la publica el servidor de autorización (JWKS).

---

# Parte 3 · Trabajo en parejas (100–112 min)

Con el laboratorio en `MODO=inseguro`:

1. Ejecutar `./fuerza_bruta.sh bruno` y pegar la salida. ¿En qué intento cayó?
2. Ejecutar `./forjar_token.sh ana docente` y usar el token contra `/calificaciones`. Pegar la salida.
3. En `api/main.go`, señalar **las tres líneas** de los FALLOS 1, 2 y 3 de `verificarTokenInseguro`, y la línea de `verificarTokenSeguro` que corrige cada uno.
4. Cambiar a `MODO=seguro`, repetir 1 y 2 y pegar las salidas (`429` y `401`).

**Pista (solo si se atoran más de 5 min):** el FALLO 2 no es una línea que *está*, sino una que **falta**. Busquen en el inseguro dónde se usa `ExpiresAt`. No se usa en ninguna parte.

## Ticket de salida (112–117 min, media hoja)

1. ¿Por qué bcrypt **no** basta contra la fuerza bruta en línea?
2. En un JWT, ¿quién debe decidir el algoritmo de verificación: el token o el servidor? ¿Qué opción de `golang-jwt` lo impone?
3. ¿Por qué el limitador **no** debe leer la IP de `X-Forwarded-For`?

---

# Parte 4 · Tarea (entregable, vinculada a la evidencia de la sesión)

**Evidencia del plan:** «Interfaz protegida con autenticación por tokens y limitación de tasa, documentada.»

Reporte breve (2 páginas) en `docs/s16-api-tokens-limite.md` del repositorio del equipo:

- Tabla con las salidas de los **dos** ataques en `inseguro` y en `seguro`.
- Por cada uno de los 3 FALLOS del verificador: la línea insegura, la opción de `golang-jwt` que lo corrige y una frase de **causa raíz** (no de síntoma).
- Un párrafo que responda: ¿por qué el limitador usa **ritmo** (cubeta) y no un **bloqueo permanente** de la cuenta?
- **Extra (+10):** añadir al laboratorio una prueba nueva `TestCWE287_Seguro_RechazaAudienciaAjena` que emita un token con `aud` distinto y verifique `401`.

## Rúbrica (100 puntos, escala 0–10, mínima aprobatoria 7)

| Criterio | Puntos |
| --- | --- |
| Demuestra ambos ataques con salida real en `inseguro` | 25 |
| Demuestra que ambos fallan en `seguro` (`429` y `401`) | 20 |
| Identifica los 3 FALLOS y su corrección exacta en `golang-jwt` | 25 |
| Explica la causa raíz y la decisión ritmo contra bloqueo | 25 |
| Respeta el confinamiento a `127.0.0.1` y el marco ético | 5 |
| **Total** | **100** (+10 extra) |

---

# Parte 5 · Errores frecuentes y qué decir

| Síntoma | Respuesta |
| --- | --- |
| `port is already allocated` | El 8086 está ocupado. Cambia el puerto del anfitrión en el compose (`127.0.0.1:8087:8080`) y en los scripts. |
| `fuerza_bruta.sh: Permission denied` | `chmod +x *.sh`. En Windows, usar Git Bash o WSL. |
| En `seguro`, el ataque da `429` desde el intento 1 | Ya gastaste las fichas en una corrida anterior. Espera unos 60 s o reinicia: `docker compose restart`. |
| `base64: invalid option` en `forjar_token.sh` | Usa Git Bash o WSL. El script solo usa `base64` sin opciones. |
| «Si cifro el JWT ya no lo pueden editar» | Lo que impide editarlo es la **firma verificada por el servidor**, no el cifrado. El cifrado (JWE) oculta el contenido; no sustituye la firma. |
| «Guardo el token en `localStorage`» | Eso lo expone a cualquier XSS (S6). En navegador conviene una cookie `HttpOnly; Secure; SameSite` (S8). |
| «El limitador en memoria no escala» | Correcto: con varias réplicas, el contador va en un almacén compartido (Redis) o en el *API gateway*. El principio es el mismo. |

---

# Parte 6 · Reactivos para el 3er Parcial (banco de preguntas)

1. **(Opción múltiple, Analizar)** Un verificador JWT lee el campo `alg` de la cabecera del token y, si vale `none`, omite la verificación de firma. ¿Qué CWE y qué categoría OWASP 2025 aplican?
   A) CWE-307, A07 · B) **CWE-287, A07** · C) CWE-327, A04 · D) CWE-352, A08
2. **(Opción múltiple, Aplicar)** ¿Qué opción de `golang-jwt/jwt/v5` impide que un token con `alg:none` sea aceptado?
   A) `WithLeeway` · B) `WithIssuer` · C) **`WithValidMethods([]string{"HS256"})`** · D) `WithExpirationRequired`
3. **(Respuesta corta, Comprender)** Explique por qué almacenar contraseñas con bcrypt no mitiga CWE-307.
   *Esperado:* bcrypt protege la base de datos si es robada (ataque fuera de línea), pero en el login en línea el servidor evalúa cada intento que llega. Sin un límite de intentos o de ritmo, el atacante prueba un diccionario completo.
4. **(Opción múltiple, Analizar)** Tras 5 intentos fallidos, una API bloquea **permanentemente** la cuenta. ¿Qué riesgo introduce?
   A) Ninguno · B) **Denegación de servicio: cualquiera puede bloquear cuentas ajenas** · C) Inyección SQL · D) Fuga de la contraseña

---

# Parte 7 · Enlace con el curso

- **S7–S8 (2.3):** bcrypt y la política de contraseñas, el bloqueo y las cookies de sesión. Hoy se ve por qué el hash no sustituye al límite de intentos.
- **S12–S13 (3.3):** `verCalificaciones` es RBAC (`docente` contra `alumno`). CWE-287 rompe la autorización **sin tocarla**, porque la entrada de identidad ya viene falsa.
- **S17 (4.3):** un bearer token viaja en cada petición. Sin TLS, cualquiera en la red lo copia: es CWE-319, el tema del miércoles.
- **S18 (5.1):** ZAP detecta la ausencia de `429` al hacer *fuzzing* del login.
- **Proyecto integrador:** la etiqueta `v0.5.0-csrf-jwt-rate` exige exactamente `verificarTokenSeguro` y los dos limitadores.

---

# Anexo · Rutas y limpieza

| Método | Ruta | Propósito |
| --- | --- | --- |
| POST | `/login` | Usuario y contraseña → JWT HS256 (15 min) |
| GET | `/calificaciones` | Protegida (`Authorization: Bearer`). El alumno ve lo suyo; el docente, todo |
| GET | `/salud` | Sonda; informa el modo activo |

Usuarios sembrados: `ana` / `Ana#Segura-2026!` (alumno) · `bruno` / `qwerty123` (alumno, contraseña débil **a propósito**) · `docente` (contraseña fuerte, no se usa en la demo).

```bash
./montar_laboratorio.sh inseguro      # levanta y verifica
MODO=seguro docker compose up -d      # cambia a la versión segura
cd api && go test -v .                # las 10 pruebas, sin Docker
docker compose down --rmi local       # limpieza total al terminar
```
