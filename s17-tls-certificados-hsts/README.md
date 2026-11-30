# S17 · Laboratorio: TLS, certificados y HSTS (CWE-319 y CWE-295)

**Universidad Nueva Galicia** · Seguridad en Desarrollo de Software · DSING007 · Grupo IDSE4A · Aula 21
Docente: Mtro. Alberto López García
Sesión 17 · **1 hora**
Tema oficial: **4.3 Capa de Conexión Segura y Capa de Seguridad de Transporte (SSL/TLS): negociación, certificados y HSTS.**

Es un laboratorio de pruebas (sandbox) con **tres contenedores** que usan la misma imagen de Go:
- **`api`**: un login por HTTP (`:8080`) y por HTTPS (`:8443`).
- **`intermediario`**: un atacante que ya desvió el tráfico de la víctima y anota todo lo que logra leer.
- **`cliente`**: la víctima, una app que hace login.

Solo se usa la biblioteca estándar de Go (`crypto/tls`, `crypto/x509`), sin dependencias externas.

| Pieza | `inseguro` | `seguro` |
| --- | --- | --- |
| **API** (`MODO`) | El login se atiende igual por HTTP y por HTTPS | HTTP solo redirige a HTTPS (`308`); HTTPS envía **HSTS**; TLS 1.2 como mínimo |
| **Cliente** (`-modo`) | Acepta `http://` y en HTTPS usa `InsecureSkipVerify: true` | Solo `https://` y revisa el certificado contra `ca.pem` |
| **Debilidad** | **CWE-319** (texto claro) y **CWE-295** (no revisa el certificado) | Mitigadas |

> ⚠️ **Recuadro legal y ético (leer en voz alta).** Interceptar comunicaciones ajenas es delito federal (Código Penal Federal, arts. 211 bis 1 a 211 bis 7; la inviolabilidad de las comunicaciones privadas está en el art. 16 constitucional). Aquí el «atacante» vive **dentro de la red privada de Docker** de tu máquina y **no publica ningún puerto**. La API solo se publica en `127.0.0.1`. **Sin autorización escrita, no se prueba.**

> ✅ **Verificado** el 24 de noviembre de 2026 con Docker 29.6.2, imagen `golang:1.26` y macOS arm64. `go test` da **8/8 PASS**. Todas las salidas de esta guía son reales. Los certificados se fabrican **al construir la imagen**, así que cada reconstrucción genera otros.

---

## Ficha de las dos debilidades

| Campo | CWE-319 | CWE-295 |
| --- | --- | --- |
| Nombre MITRE | Cleartext Transmission of Sensitive Information | Improper Certificate Validation |
| En simple | La contraseña viaja **sin cifrar** | Se cifra, pero **sin comprobar con quién** |
| OWASP Top 10:2025 | **A04** Cryptographic Failures | **A04** Cryptographic Failures (y A07 si la credencial termina en manos del atacante) |
| Causa raíz | Servidor y cliente aceptan `http://` para datos sensibles | `InsecureSkipVerify: true` (o `curl -k`): el cliente acepta cualquier certificado |
| Quién lo arregla | El **servidor** (solo HTTPS, redirección, HSTS) **y** el **cliente** (solo `https://`) | Solo el **cliente**. El servidor no puede impedirlo |
| Tríada CIA | **C** (contraseña y token leídos) · **I** (el tráfico se puede alterar) | **C** e **I** (el impostor lee y reenvía todo) |
| Mitigación en Go | `http.Redirect(..., 308)`, cabecera `Strict-Transport-Security`, `tls.Config{MinVersion: tls.VersionTLS12}` | `tls.Config{RootCAs: pool}` y **nunca** `InsecureSkipVerify` |
| Detección | ZAP y testssl.sh: «HTTP sin redirección», «falta HSTS» (S18) | `gosec` **G402** («TLS InsecureSkipVerify set true») en CI (S21) |

---

# Parte 0 · Montaje

## 0.1 Prerrequisitos

**Docker** con el daemon activo y **`curl`**. En Windows, usar Git Bash o WSL para los `.sh`. No hace falta Go en el anfitrión.

## 0.2 Qué es cada archivo

```txt
s17-tls-certificados-hsts/
├── docker-compose.yml     # 3 servicios, misma imagen, distinto "papel"
├── montar_laboratorio.sh  # construye (corre pruebas + fabrica certificados), enciende y verifica
├── demo.sh                # las demos con nombre: texto-claro | tunel-tls | impostor | directo | atacante
└── lab/
    ├── Dockerfile         # dos etapas; go test; "lab certs"; distroless nonroot
    ├── go.mod             # sin dependencias externas
    ├── main.go            # elige el papel: certs | api | intermediario | cliente
    ├── certs.go           # fabrica la CA, la credencial legitima y la FALSA
    ├── api.go             # la API (aqui vive el lado servidor de CWE-319)
    ├── intermediario.go   # el atacante: tunel HTTP, tunel HTTPS y suplantador TLS
    ├── cliente.go         # la victima (aqui vive CWE-295)
    └── main_test.go       # 8 pruebas: el fallo existe / el fallo desaparece
```

## 0.3 Levantar y verificar (salida real)

```bash
$ ./montar_laboratorio.sh inseguro
>> Salud:
{"estado":"ok","modo":"inseguro"}
>> Verificacion de aislamiento (la API en 127.0.0.1; el intermediario SIN puertos):
SERVICE         PORTS
api             127.0.0.1:8443->8443/tcp, 127.0.0.1:8088->8080/tcp
intermediario
```

> **Hazlo 10 minutos antes de clase.** La primera construcción descarga la imagen `golang:1.26` si no está en caché.

---

# Parte 1 · Encuadre (0–5 min)

> 🎯 HTTPS promete **dos** cosas: **nadie lee lo que mandas** (cifrado) y **hablas con quien crees** (certificado). Hoy rompemos cada promesa por separado: primero sin cifrado (CWE-319) y después con cifrado pero sin comprobar al otro lado (CWE-295). La segunda es la más traicionera, porque **parece** segura.

### Vocabulario en un minuto

| Palabra | Qué es, en simple |
| --- | --- |
| **TLS** | El «túnel» que cifra la conversación. HTTPS = HTTP dentro de TLS. (SSL es su nombre antiguo y ya obsoleto.) |
| **Certificado** | La credencial del servidor: «yo soy `api`», más su llave pública. |
| **CA** (Autoridad Certificadora) | Quien **firma** las credenciales. Tu sistema trae una lista de CA en las que confía. Como una INE: vale porque la emite el INE. |
| **Intermediario (MITM)** | Alguien que se mete entre tú y el servidor y reenvía todo. Se logra con Wi-Fi falso, ARP spoofing o DNS falso (5.1c). |
| **HSTS** | Cabecera con la que el servidor le dice al navegador: «a partir de hoy, conmigo **solo** por HTTPS». |
| **`InsecureSkipVerify`** / **`curl -k`** | «No revises el certificado». Es el interruptor que crea CWE-295. |

### Mapa minuto a minuto (1 hora)

| Min | Bloque |
| --- | --- |
| 0–5 | Encuadre, recuadro legal y vocabulario |
| 5–17 | **B1** CWE-319: login por HTTP y el atacante lo lee |
| 17–24 | **B2** Contraste: el mismo atacante frente a TLS legítimo |
| 24–40 | **B3** CWE-295: certificado falso y cliente que no revisa |
| 40–50 | **B4** El arreglo: API en `seguro` y cliente en `seguro` |
| 50–57 | Trabajo en parejas y ticket de salida |
| 57–60 | Tarea |

**Si el tiempo se aprieta:** B2 baja a 3 minutos (solo se muestran los bytes cifrados) y el trabajo en parejas pasa a ser tarea. **B3 y B4 no se recortan.**

---

# Parte 2 · Bloques de clase (salidas verificadas)

## B1 · CWE-319: la contraseña en texto claro (5–17 min)

Situación: la víctima hace login por `http://` y el atacante ya desvió su tráfico. `-desvio` simula ese desvío: el cliente **cree** que habla con `api`.

```bash
$ ./demo.sh texto-claro
>> cliente MODO=inseguro  ->  POST http://api:8080/login   (trafico desviado a intermediario:9080)
>> SIN TLS: todo viajo en texto claro
>> HTTP 200
>> respuesta: {"token":"46dfd3222209624070c265145bf9b386"}
```

Para la víctima, todo funcionó. Ahora, lo que vio el atacante:

```bash
$ ./demo.sh atacante
[TUNEL :9080] el atacante LEE en texto claro:
POST /login HTTP/1.1
Host: api:8080
User-Agent: Go-http-client/1.1
Content-Length: 49
Content-Type: application/json

{"usuario":"ana","contrasena":"Ana#Segura-2026!"}
```

**La contraseña de Ana, completa y legible.** Da igual que sea larga y robusta, o que el servidor la guarde con bcrypt (S7): se robó **en el camino**, no en la base de datos.

> **Pregunta de predicción para B2:** «Si la víctima usa `https://` y el atacante hace **exactamente lo mismo** (reenviar y anotar), ¿qué va a ver?»

## B2 · Contraste: el mismo túnel frente a TLS legítimo (17–24 min)

```bash
$ ./demo.sh tunel-tls
>> cliente MODO=seguro  ->  POST https://api:8443/login   (trafico desviado a intermediario:9444)
>> TLS 1.3 · certificado de "api" firmado por "CA del Laboratorio S17 (UNG)"
>> HTTP 200

$ ./demo.sh atacante
[TUNEL :9444] el atacante solo ve 1495 bytes cifrados: 16030105d2010005ce0303a085550fc1a1cd1982b2f5e130da754914c1bedf62dc12a704e53e6dc600653b20b7f968b7...
[TUNEL :9444] el atacante solo ve 64 bytes cifrados: 140303000101170303003549bcca84ce1cd04aef21a82b67f175b9b0175c09be28415abe97e6d545b6eb3f5a184864f8...
[TUNEL :9444] el atacante solo ve 218 bytes cifrados: 17030300d5bce63d5a93cfcefca27f5db779c02684100bd92d11f20b80028ecc717c1ec566018d854075b7870b0c7ae0...
```

El atacante tiene **los mismos bytes**, pero no puede leerlos. Lo único que reconoce son los encabezados del protocolo: `16 03 01` = «mensaje de saludo de TLS» (*handshake*) y `17 03 03` = «datos de aplicación cifrados». La contraseña viaja dentro del bloque `17`.

**Cómo sabe el cliente que habla con la API de verdad.** Lo muestra la línea `certificado de "api" firmado por "CA del Laboratorio S17 (UNG)"`. Desde tu máquina, `curl` hace la misma revisión:

```bash
$ curl -s https://localhost:8443/salud
curl: (60) SSL certificate problem: unable to get local issuer certificate     # tu maquina no conoce esa CA

$ docker compose cp api:/certs/ca.pem ./ca.pem
$ curl -s --cacert ca.pem https://localhost:8443/salud
{"estado":"ok","modo":"inseguro"}                                              # ahora si confia
```

> **El error 60 es la seguridad funcionando, no un fallo.** La reacción típica es «le pongo `-k` y ya». Eso es exactamente B3.

## B3 · CWE-295: el impostor y el cliente que no revisa (24–40 min)

El atacante ahora **termina** la conexión TLS él mismo, con una credencial **falsa** que también dice «soy `api`», pero firmada por él mismo (en `certs.go`, la parte 3).

**Pregunta de predicción:** «El cliente usa HTTPS. Le llega un certificado que dice `api`, pero no lo firmó ninguna CA de confianza. ¿Se conecta?»

```bash
$ ./demo.sh impostor
>> cliente MODO=inseguro  ->  POST https://api:8443/login   (trafico desviado a intermediario:9443)
>> TLS 1.3 · certificado de "api" firmado por "api"
>> HTTP 200
>> respuesta: {"token":"c018ca5c78c026dc2203c0d4a1eb94fb"}
```

Hay **TLS 1.3**, que es lo más moderno, y la víctima no nota nada. Pero el certificado está **«firmado por "api"»**, es decir, firmado por sí mismo. Y el atacante:

```bash
$ ./demo.sh atacante
[SUPLANTADOR :9443] la victima acepto el certificado falso. Peticion DESCIFRADA:
POST /login HTTP/1.1
Host: api:8443
Content-Type: application/json

{"usuario":"ana","contrasena":"Ana#Segura-2026!"}
[SUPLANTADOR :9443] respuesta de la API real, leida por el atacante:
{"token":"c018ca5c78c026dc2203c0d4a1eb94fb"}
```

**La contraseña y el token, ambos en manos del atacante, a pesar de TLS 1.3.** La conexión iba cifrada, pero cifrada **hacia el atacante**. Él descifra, lee, vuelve a cifrar hacia la API real y le devuelve la respuesta a la víctima, que nunca se entera.

El culpable es **una línea** del cliente (`cliente.go`):

```go
// ================== VERSION INSEGURA (CWE-295) ==================
cfg.InsecureSkipVerify = true
```

La misma víctima, con el cliente en modo seguro:

```bash
$ ./demo.sh impostor seguro
>> cliente MODO=seguro  ->  POST https://api:8443/login   (trafico desviado a intermediario:9443)
>> CONEXION RECHAZADA, no se envio nada: Post "https://api:8443/login": tls: failed to verify certificate: x509: certificate signed by unknown authority
```

El código que lo hace:

```go
// ================== VERSION SEGURA (mitiga CWE-295) ==================
pool := x509.NewCertPool()
pool.AppendCertsFromPEM(pem)   // confiamos SOLO en la CA del laboratorio
cfg.RootCAs = pool
cfg.MinVersion = tls.VersionTLS12
```

Go revisa **tres cosas** por sí solo: que la credencial la firme una CA de la lista, que diga el nombre al que nos conectamos (`api`) y que no esté vencida. Si falla cualquiera, corta **antes** de mandar un solo byte de la contraseña. Y el atacante solo alcanza a anotar esto:

```txt
http: TLS handshake error from 172.23.0.4:42674: remote error: tls: bad certificate
```

> **¿De dónde sale `InsecureSkipVerify` en la vida real?** Casi siempre de un error de desarrollo («certificate signed by unknown authority» contra un servidor de pruebas) y de una respuesta de foro: «ponle `InsecureSkipVerify: true`». Se queda en el código y llega a producción. La solución correcta es **agregar la CA de pruebas al pool** (`RootCAs`), como hace el modo seguro, no apagar la revisión.

## B4 · El arreglo del lado servidor y su límite (40–50 min)

Montamos la API en modo seguro:

```bash
$ MODO=seguro docker compose up -d
$ curl -sk https://127.0.0.1:8443/salud
{"estado":"ok","modo":"seguro"}
```

**¿La redirección a HTTPS salva a la víctima de B1?** Repetimos B1 con el cliente inseguro:

```bash
$ ./demo.sh texto-claro inseguro
>> cliente MODO=inseguro  ->  POST http://api:8080/login   (trafico desviado a intermediario:9080)
>> SIN TLS: todo viajo en texto claro
>> HTTP 308
>> Location: https://api:8443/login

$ ./demo.sh atacante
[TUNEL :9080] el atacante LEE en texto claro:
POST /login HTTP/1.1
...
{"usuario":"ana","contrasena":"Ana#Segura-2026!"}
```

**No la salva.** El servidor contestó «vete a HTTPS» (`308`), pero **la contraseña ya había viajado en claro** en esa primera petición. La redirección protege lo que viene **después**, no lo que ya se envió. Por eso hacen falta dos cosas más:

1. **HSTS:** en las respuestas HTTPS el servidor ahora envía

   ```bash
   $ ./demo.sh directo seguro
   >> TLS 1.3 · certificado de "api" firmado por "CA del Laboratorio S17 (UNG)"
   >> HTTP 200
   >> Strict-Transport-Security: max-age=63072000; includeSubDomains
   ```

   Un **navegador** que ya vio esa cabecera convierte por su cuenta `http://` en `https://` **antes de enviar nada**, durante 2 años. El hueco que queda es la **primera** visita, y lo cierra la lista *HSTS preload* que traen los navegadores.
2. **El cliente debe usar `https://` desde el inicio.** Una app o un microservicio no es un navegador y no aplica HSTS. Por eso el cliente seguro se niega:

   ```bash
   $ ./demo.sh texto-claro seguro
   >> CONEXION RECHAZADA, no se envio nada: politica del cliente: solo https:// (CWE-319)
   ```

**El límite del servidor frente a CWE-295.** Con la API en modo seguro, el impostor **sigue** funcionando contra un cliente inseguro:

```bash
$ ./demo.sh impostor inseguro        # API en MODO=seguro
>> TLS 1.3 · certificado de "api" firmado por "api"
>> HTTP 200
>> Strict-Transport-Security: max-age=63072000; includeSubDomains
>> respuesta: {"token":"9a32f8220e6bf393dd1c575f0b8f566c"}
```

Hasta la cabecera HSTS llegó, **reenviada por el atacante**. La API hizo todo bien, pero la víctima nunca habló con ella.

> ✅ **Comprobación de 60 segundos.** CWE-319 se arregla entre los dos lados: el servidor no atiende por HTTP (`308` y HSTS) y el cliente solo usa `https://`. CWE-295 se arregla **solo en el cliente**: si el cliente no revisa el certificado, ninguna configuración del servidor lo protege.

Toda la clase en una orden (si tienen Go instalado):

```bash
$ cd lab && go test -v .
--- PASS: TestCWE295_Inseguro_AceptaAlImpostor (0.01s)
--- PASS: TestCWE295_Seguro_RechazaAlImpostor (0.00s)
--- PASS: TestCWE295_Seguro_AceptaAlServidorLegitimo (0.00s)
--- PASS: TestCWE319_Inseguro_LoginFuncionaPorHTTP (0.00s)
--- PASS: TestCWE319_Seguro_ClienteSeNiegaAUsarHTTP (0.00s)
--- PASS: TestCWE319_Seguro_HTTPRedirigeConCodigo308 (0.00s)
--- PASS: TestHSTS_SoloEnModoSeguro (0.00s)
--- PASS: TestTLS_ServidorRechazaTLS11 (0.00s)
ok  	escuela/lab	0.538s
```

`TestTLS_ServidorRechazaTLS11` comprueba la parte de **negociación** del tema: un cliente que solo habla TLS 1.1 (obsoleto desde el RFC 8996) es rechazado.

---

# Parte 3 · Trabajo en parejas y ticket (50–57 min)

1. Ejecutar `./demo.sh impostor` y después `./demo.sh atacante`. Copiar la línea donde aparece la contraseña.
2. En `lab/cliente.go`, señalar la línea de CWE-295 y las tres líneas que la reemplazan en modo seguro.
3. Ejecutar `./demo.sh impostor seguro` y copiar el error. ¿Cuál de las tres revisiones falló?

**Ticket de salida (media hoja):**
1. ¿Qué dos promesas hace HTTPS? ¿Cuál rompe CWE-319 y cuál CWE-295?
2. ¿Por qué la redirección `308` no protegió la contraseña de la primera petición?
3. Un compañero «arregla» el error `certificate signed by unknown authority` con `InsecureSkipVerify: true`. ¿Qué debió hacer?

---

# Parte 4 · Tarea (evidencia: «Reporte de configuración TLS con la calificación obtenida en la herramienta de evaluación»)

Reporte breve en `docs/s17-tls.md`:

- Las salidas de `texto-claro`, `tunel-tls` e `impostor` con el cliente inseguro, y de `impostor seguro`, cada una con lo que anotó el atacante.
- Una tabla: qué arregla el servidor y qué arregla el cliente, para CWE-319 y para CWE-295.
- **Evaluación con herramienta** (solo contra `127.0.0.1:8443`): `testssl.sh --add-ca ca.pem https://127.0.0.1:8443` (versión 3.2.4 de la base de conocimientos). Pegar el resumen de protocolos, cifrados y HSTS en `MODO=inseguro` y en `MODO=seguro`, y explicar la diferencia en HSTS.
- **Extra (+10):** correr `gosec ./...` sobre `lab/` y pegar el hallazgo **G402** que señala `InsecureSkipVerify`.

## Rúbrica (100 puntos, escala 0–10, mínima aprobatoria 7)

| Criterio | Puntos |
| --- | --- |
| Demuestra CWE-319 y CWE-295 con salidas reales de la víctima y del atacante | 30 |
| Demuestra las mitigaciones (`308`, HSTS, rechazo `unknown authority`, `solo https://`) | 25 |
| Tabla servidor contra cliente, correcta y justificada | 20 |
| Evaluación con testssl.sh e interpretación de HSTS | 20 |
| Respeta el confinamiento (`127.0.0.1` y red privada de Docker) y el marco ético | 5 |
| **Total** | **100** (+10 extra) |

---

# Parte 5 · Errores frecuentes y qué decir

| Síntoma | Respuesta |
| --- | --- |
| `port is already allocated` (8443 u 8088) | Cambiar el puerto del anfitrión en el compose. Las demos no lo usan: corren dentro de la red de Docker. |
| `curl: (60)` desde mi máquina | Correcto: tu máquina no confía en la CA del laboratorio. Usa `--cacert ca.pem`, **no** `-k`. |
| «Con HTTPS ya está, ¿no?» | B3: TLS 1.3 y la contraseña robada. HTTPS sin revisar el certificado no protege de un intermediario. |
| «¿Y un certificado autofirmado en producción?» | Solo si el cliente lo **fija** (*pinning*) o lo agrega a su pool. Para servicios públicos se usa una CA reconocida (Let's Encrypt es gratuita). |
| «HSTS lo arregla todo» | HSTS lo aplican los navegadores. Una app o un microservicio necesita su propia política: solo `https://` y revisar el certificado. |

# Parte 6 · Reactivos para el 3er Parcial

1. **(Opción múltiple, Analizar)** Un cliente Go usa `tls.Config{InsecureSkipVerify: true}`. ¿Qué CWE introduce? A) CWE-319 · B) **CWE-295** · C) CWE-327 · D) CWE-307
2. **(Opción múltiple, Comprender)** Un servidor responde `308` de `http://` a `https://`. Un cliente envía su contraseña por `POST http://…/login`. ¿Qué pasa? A) La redirección cifra la contraseña · B) **La contraseña ya viajó en claro en esa primera petición** · C) El navegador bloquea el POST · D) Se pierde la contraseña
3. **(Respuesta corta, Analizar)** ¿Por qué CWE-295 no se puede mitigar desde el servidor? *Esperado:* el impostor termina la conexión con su propio certificado y la víctima nunca llega al servidor real. Solo el cliente puede negarse a aceptar una credencial no firmada por una CA de confianza.
4. **(Opción múltiple, Aplicar)** ¿Qué cabecera indica al navegador usar solo HTTPS durante un periodo? A) `Content-Security-Policy` · B) `X-Frame-Options` · C) **`Strict-Transport-Security`** · D) `Access-Control-Allow-Origin`

# Parte 7 · Enlace con el curso

- **S16 (4.2):** el pase Bearer del lunes viaja en cada petición. Sin TLS (B1) o con CWE-295 (B3), el atacante lo copia y lo usa.
- **S10 y S11 (3.2):** firmas, llaves y certificados en Go. Hoy se ve para qué sirve la cadena de confianza.
- **5.1c (IND-5):** el desvío que aquí se simula con `-desvio` es el ARP spoofing o MITM de ese laboratorio de red.
- **S18 (5.1):** ZAP y testssl.sh reportan HTTP sin redirección y la falta de HSTS.
- **S21 (5.3):** `gosec` G402 detecta `InsecureSkipVerify` en la tubería de CI.
- **Proyecto integrador:** la etiqueta `v0.6.0-tls-hsts` exige TLS 1.2 o superior, redirección y HSTS.

---

# Anexo · Demos y limpieza

| Demo | Qué hace |
| --- | --- |
| `./demo.sh texto-claro [modo-cliente]` | Login por `http://`, a través del túnel del atacante (`:9080`) |
| `./demo.sh tunel-tls` | Login HTTPS legítimo a través del túnel (`:9444`): el atacante solo ve bytes cifrados |
| `./demo.sh impostor [modo-cliente]` | Login HTTPS contra el suplantador (`:9443`) con certificado falso |
| `./demo.sh directo [modo-cliente]` | Login HTTPS directo a la API, sin atacante |
| `./demo.sh atacante` | Últimas 25 líneas de lo que anotó el atacante |

```bash
./montar_laboratorio.sh inseguro     # o: seguro
MODO=seguro docker compose up -d     # cambiar la API a seguro sin reconstruir
docker compose down --rmi local      # limpieza total
```
