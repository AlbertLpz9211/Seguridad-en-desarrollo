# S20 · Laboratorio: modelado STRIDE y matriz de riesgo (CWE-502, CWE-117 y CWE-778)

**Universidad Nueva Galicia** · Seguridad en Desarrollo de Software · DSING007 · Grupo IDSE4A · Aula 21
Docente: Mtro. Alberto López García
Sesión 20 · lunes 7 de diciembre de 2026 · **2 horas (13:00 a 15:00)**
Tema oficial: **5.2 Identificación de amenazas y análisis de riesgos: modelado STRIDE y matriz de riesgo.**
Evidencia del plan: **"Reporte de riesgos identificados y plan de mitigación correspondiente."** · Criterio: **BC-4** (Análisis de riesgos y STRIDE)

Hoy no solo se dibuja un modelo de amenazas: se **ejecuta**. Una API en Go (`api`) guarda la sesión del usuario como una estructura serializada en una cookie. Con esa sola decisión de diseño aparecen tres debilidades que se ubican en dos letras de STRIDE y se ponderan en la matriz de riesgo:

| Letra | CWE | Qué pasa en el laboratorio |
| --- | --- | --- |
| **T** (Tampering) | **CWE-502** deserialización de datos no confiables | El alumno cambia su rol a `admin` editando la cookie |
| **R** (Repudiation) | **CWE-117** neutralización incorrecta de salida en registros | Una entrada con salto de línea fabrica una línea falsa en la bitácora |
| **R** (Repudiation) | **CWE-778** registro insuficiente | Los fallos de autorización no dejan rastro |

Solo se usa la biblioteca estándar de Go (`encoding/gob`, `crypto/hmac`, `log/slog`), sin dependencias externas.

| Pieza | `inseguro` | `seguro` |
| --- | --- | --- |
| **Cookie de sesión** | `base64(gob(SesionAbierta))`: sin firma, sin tope de tamaño, con un campo `interface{}` | `payload.HMAC-SHA256`, tope de 512 bytes, tipos cerrados, lista de roles, caducidad de 1 hora |
| **Bitácora** | Texto plano con el dato del cliente pegado tal cual | Una línea JSON por evento (`log/slog`); el salto de línea queda **escapado** y el dato se acota a 64 caracteres |
| **Fallos de autorización** | `403` y `401` sin rastro | Cada fallo se registra: `acceso_denegado`, `sesion_invalida`, `sesion_ausente`, `login_fallido` |
| **Cuerpo de `/login`** | Sin tope | `http.MaxBytesReader` de 4096 bytes |
| **Debilidad** | **CWE-502**, **CWE-117**, **CWE-778** | Mitigadas |

> **Recuadro legal y ético (leer en voz alta).** Este laboratorio es de **uso didáctico**. Todo corre en **127.0.0.1** (la API se publica solo en `127.0.0.1:8091`) y en la **red privada de Docker** de tu propia máquina. Falsificar cookies, alterar bitácoras o probar escaladas de privilegios en sistemas ajenos, sin autorización escrita, es delito (Código Penal Federal, arts. 211 bis 1 a 211 bis 7). Los scripts `demo.sh` tienen el destino **fijo** en `127.0.0.1:8091`; no lo cambies. Rige el marco ético del curso (S2 y S19): alcance acotado, autorización formal y cero daño colateral.

> **Verificado** el 7 de diciembre de 2026 con Go 1.26.5, Docker 29.6.2 (Docker Desktop, macOS arm64) e imagen `golang:1.26`. `gofmt -l` sin salida, `go vet ./...` limpio y `go test` da **13/13 PASS** (en el anfitrión y dentro del contenedor). Todas las salidas de esta guía se tomaron de la corrida real de los contenedores y de los scripts `calcular_cvss.py` y `matriz_riesgo.py`; las horas de las bitácoras cambian en cada corrida y las IP de Docker (`172.x.0.1`) pueden variar.

---

## Ficha de las tres debilidades

| Campo | CWE-502 | CWE-117 | CWE-778 |
| --- | --- | --- | --- |
| Nombre MITRE | Deserialization of Untrusted Data | Improper Output Neutralization for Logs | Insufficient Logging |
| En simple | El servidor **cree** lo que dice una cookie que escribió el cliente | El cliente escribe **líneas enteras** de la bitácora | Pasa algo grave y **no queda constancia** |
| STRIDE | **T** (con consecuencia en **E**) | **R** (también toca **T** de la bitácora) | **R** |
| OWASP Top 10:2025 | **A08** Software or Data Integrity Failures | **A09** Security Logging and Alerting Failures | **A09** Security Logging and Alerting Failures |
| OWASP API Security Top 10:2023 | API5 (la consecuencia es saltarse la autorización por función); API2 si la cookie sustituye a la autenticación | Sin categoría propia | Sin categoría propia |
| Causa raíz | `gob.Decode` sobre bytes que controla el cliente, sin firma, sin límite y con un campo `interface{}` | `fmt.Fprintf` con el dato del cliente sin neutralizar el `\n` | El `403` se responde, pero nadie llama a la bitácora |
| Síntoma | `rol:"admin"` y acceso a `/admin/calificaciones` | Dos líneas en la bitácora por un solo evento real | La bitácora está vacía justo cuando hubo un ataque |
| Tríada CIA | **I** (rol alterado), **C** (lee calificaciones), **A** (cookie enorme) | **I** de la bitácora | Trazabilidad (rendición de cuentas): sin ella no se prueba autoría |
| Quién lo arregla | El **servidor** (la llave la guarda el servidor) | El **servidor** (formato del registro) | El **servidor** (decide qué se registra) |
| Mitigación en Go | `hmac.New(sha256.New, k)` + `hmac.Equal`; tipos cerrados; lista de roles; tope de tamaño | `slog.NewJSONHandler` (una línea JSON por evento) y acotar el dato | `a.evento("warn", "acceso_denegado", ...)` en cada rama de fallo |
| Detección | Revisión: todo `Decode` de datos del cliente debe ir después de verificar una firma; pruebas de tabla como las del laboratorio | Pruebas que cuentan líneas; reglas de SAST para inyección en bitácoras (S21) | Pruebas que exigen un evento por cada fallo; alertas sobre `acceso_denegado` (S22) |

> **Nota honesta sobre Go.** En Java, Python (`pickle`) o PHP, deserializar datos no confiables suele llevar a **ejecución remota de código**. `encoding/gob` **no ejecuta código**: aquí el impacto es de **integridad** (se fabrica la sesión que uno quiera), **confidencialidad** y **disponibilidad** (decodificar sin tope). Por eso en la matriz H1 pesa por su impacto sobre los datos, no por RCE. Nunca la pongas como "ejecución remota" si no la demostraste.

---

# Parte 0 · Montaje

## 0.1 Prerrequisitos

**Docker** con el daemon activo, **`curl`** y **`python3`** (solo para `calcular_cvss.py` y `matriz_riesgo.py`, que usan únicamente la biblioteca estándar). En Windows, usar Git Bash o WSL para los `.sh`. No hace falta Go en el anfitrión: las pruebas corren **dentro** de la construcción de la imagen.

## 0.2 Qué es cada archivo

```txt
s20-stride-matriz-riesgo/
├── README.md                      # este guion
├── PLANTILLA_REPORTE_RIESGOS.md   # la plantilla del reporte que entrega el alumno
├── docker-compose.yml             # api (127.0.0.1:8091) + herramienta (sin red, bajo demanda)
├── montar_laboratorio.sh          # construye (corre las pruebas), enciende y verifica
├── demo.sh                        # pruebas | reiniciar | forjar | log-forging | denegaciones | bitacora | cvss | matriz
├── calcular_cvss.py               # calculadora CVSS v3.1 (stdlib) con autoprueba
├── matriz_riesgo.py               # matriz 5x5, P x I y verificación aritmética
└── api/
    ├── Dockerfile                 # dos etapas; go test; distroless nonroot
    ├── go.mod                     # sin dependencias externas (por eso no hay vendor/)
    ├── main.go                    # MODO=inseguro | seguro, comentado línea por línea
    ├── main_test.go               # 13 pruebas: el fallo existe / el fallo desaparece
    └── openapi.yaml               # contrato de las 4 rutas
```

## 0.3 Levantar y verificar (salida real)

```bash
$ ./montar_laboratorio.sh inseguro
>> Esperando a que la API responda
>> Salud:
{"estado":"ok","modo":"inseguro"}
>> Verificacion de aislamiento (el puerto debe aparecer SOLO como 127.0.0.1):
SERVICE   PORTS
api       127.0.0.1:8091->8080/tcp
>> Listo. Demos: ./demo.sh  ·  Limpieza: docker compose down --rmi local
```

La línea clave de aislamiento es `127.0.0.1:8091->8080/tcp`: el puerto solo existe en tu máquina. Comprobación adicional desde la IP de la red local del anfitrión (debe **fallar**):

```bash
$ curl -s -m 3 -o /dev/null -w "desde la LAN: %{http_code}\n" http://<IP-de-tu-red-local>:8091/salud
desde la LAN: 000
```

`000` significa "no hubo conexión": el servicio no es alcanzable desde fuera de tu máquina.

> **Hazlo 10 minutos antes de clase.** La primera construcción descarga `golang:1.26` y la imagen base distroless si no están en caché. Puertos prohibidos para este laboratorio (ocupados por otros proyectos): 8080, 8086, 8088, 8089, 8090 y 8443.

## 0.4 Montaje desde cero (copiar y pegar)

Todo lo siguiente se probó en un directorio vacío. Cada bloque crea **un archivo completo**. Empieza en una carpeta nueva.

**Paso 1. Carpetas y módulo.**

```bash
mkdir -p s20-stride-matriz-riesgo/api && cd s20-stride-matriz-riesgo
cat > api/go.mod <<'EOF'
module escuela/s20

go 1.26
EOF
```

**Paso 2. `api/main.go`** (la API; el único archivo grande, comentado línea por línea).

```bash
cat > api/main.go <<'EOF'
// ============================================================================
//  main.go  ·  Laboratorio S20: STRIDE y matriz de riesgo en una API real
//  Seguridad en Desarrollo de Software (DSING007) — Universidad Nueva Galicia
// ----------------------------------------------------------------------------
//  Una sola API con TRES debilidades, cada una en una letra de STRIDE:
//    CWE-502  Deserializacion de datos no confiables ... T (Tampering)
//    CWE-117  Neutralizacion incorrecta de salida en registros ... R (Repudiation)
//    CWE-778  Registro insuficiente ... R (Repudiation)
//  MODO=inseguro | seguro decide la "personalidad". Solo biblioteca estandar.
//  USO DIDACTICO: todo corre en 127.0.0.1 y en la red privada de Docker.
//  Los comentarios van en la linea de arriba o a la derecha de cada linea.
// ============================================================================

// "package main" declara que este archivo produce un programa ejecutable.
package main

// "import" trae las bibliotecas estandar que usamos.
import (
	"bytes"           // bytes.Buffer: acumula bytes en memoria (para gob)
	"context"         // contexto de slog (aqui, vacio)
	"crypto/hmac"     // HMAC: codigo de autenticacion de mensajes (integridad)
	"crypto/rand"     // numeros aleatorios criptograficos (la llave HMAC)
	"crypto/sha256"   // SHA-256, la funcion hash dentro del HMAC
	"crypto/subtle"   // comparacion en tiempo constante de contrasenas
	"encoding/base64" // codifica bytes como texto apto para una cookie
	"encoding/gob"    // serializacion binaria nativa de Go (el "pickle" de Go)
	"encoding/json"   // JSON para las respuestas y el cuerpo de /login
	"errors"          // errors.New y errors.Is
	"flag"            // lee opciones de la linea de comandos (-usuario, -rol)
	"fmt"             // formato de texto (Printf, Sprintf)
	"io"              // io.Writer: "algo donde se puede escribir"
	"log"             // log.Fatal para errores al arrancar
	"log/slog"        // registro estructurado (una linea JSON por evento)
	"net"             // net.SplitHostPort: separa IP y puerto
	"net/http"        // servidor HTTP
	"os"              // variables de entorno y argumentos
	"strings"         // utilidades de texto
	"time"            // fechas y duraciones
	"unicode/utf8"    // cuenta y corta texto por caracteres, no por bytes
)

// Constantes de las dos "personalidades" del servidor.
const (
	ModoInseguro = "inseguro" // sin firma, sin limites, registro crudo e incompleto
	ModoSeguro   = "seguro"   // HMAC, limites, tipos cerrados, registro estructurado
)

// Limites del modo seguro. Un numero con nombre se explica solo.
const (
	maxCookie   = 512           // bytes maximos de la cookie antes de siquiera decodificar
	maxCuerpo   = 4096          // bytes maximos del cuerpo de /login
	maxCampoLog = 64            // caracteres maximos de un dato del cliente dentro del registro
	vidaSesion  = 1 * time.Hour // la cookie firmada caduca a la hora
	nombreCook  = "sesion"      // nombre de la cookie de sesion
)

// Usuarios de PRUEBA del laboratorio (no hay base de datos a proposito).
var usuarios = map[string]struct{ Contrasena, Rol string }{
	"ana":  {"Ana#Segura-2026!", "alumno"}, // usuario comun
	"rosa": {"Rosa#Admin-2026!", "admin"},  // administradora
}

// Roles que el servidor acepta como validos (lista cerrada, "allow-list").
var rolesPermitidos = map[string]bool{"alumno": true, "docente": true, "admin": true}

// ============================================================================
//  PARTE 1 · LA SESION SERIALIZADA EN LA COOKIE
// ============================================================================

// SesionAbierta es la estructura del modo INSEGURO. Su campo Extra es de tipo
// interface{}: puede contener "cualquier cosa" que gob sepa reconstruir.
type SesionAbierta struct {
	Usuario string                 // quien eres
	Rol     string                 // que puedes hacer (el servidor CONFIA en este texto)
	Extra   map[string]interface{} // "preferencias": valores de tipo arbitrario
}

// SesionFirmada es la estructura del modo SEGURO. Tipos CERRADOS: ningun campo
// interface{}, asi que el decodificador solo puede producir estos 3 campos.
type SesionFirmada struct {
	Usuario string // quien eres
	Rol     string // se valida contra la lista cerrada rolesPermitidos
	Expira  int64  // instante de caducidad (segundos Unix)
}

// init se ejecuta solo, al cargar el programa. gob necesita que registremos
// los tipos que pueden viajar dentro de un interface{}.
func init() {
	gob.Register(map[string]interface{}{}) // permite mapas anidados en Extra
	gob.Register([]interface{}{})          // permite listas anidadas en Extra
}

// ---- Errores del modo seguro: uno por cada razon de rechazo ----------------
var (
	ErrTamano   = errors.New("cookie demasiado grande")       // supera maxCookie
	ErrFormato  = errors.New("cookie con formato invalido")   // no es payload.firma
	ErrFirma    = errors.New("firma HMAC invalida")           // alguien la altero
	ErrRol      = errors.New("rol fuera de la lista cerrada") // rol inventado
	ErrExpirada = errors.New("sesion expirada")               // paso su vida util
)

// ---- INSEGURO (CWE-502) -----------------------------------------------------

// codificarAbierta serializa la sesion con gob y la pasa a base64.
func codificarAbierta(s SesionAbierta) (string, error) {
	var b bytes.Buffer                                   // buzon en memoria
	if err := gob.NewEncoder(&b).Encode(s); err != nil { // serializa la estructura
		return "", err // si falla, avisa
	}
	return base64.StdEncoding.EncodeToString(b.Bytes()), nil // bytes -> texto
}

// decodificarAbierta es la causa raiz de CWE-502: reconstruye la estructura
// que le manda el CLIENTE sin comprobar quien la escribio, de que tamano es
// ni que contiene. Cualquiera que sepa el formato fabrica la sesion que quiera.
func decodificarAbierta(valor string) (SesionAbierta, error) {
	var s SesionAbierta                                  // destino vacio
	crudo, err := base64.StdEncoding.DecodeString(valor) // texto -> bytes (sin limite)
	if err != nil {                                      // base64 roto
		return s, err
	}
	err = gob.NewDecoder(bytes.NewReader(crudo)).Decode(&s) // bytes -> estructura (sin firma)
	return s, err                                           // lo que diga el cliente, es verdad
}

// ---- SEGURO (mitiga CWE-502) ------------------------------------------------

// codificarFirmada devuelve  base64url(payload) + "." + base64url(HMAC-SHA256).
func codificarFirmada(s SesionFirmada, clave []byte) (string, error) {
	var b bytes.Buffer                                   // buzon en memoria
	if err := gob.NewEncoder(&b).Encode(s); err != nil { // serializa tipos cerrados
		return "", err
	}
	p := base64.RawURLEncoding.EncodeToString(b.Bytes())  // payload como texto
	m := hmac.New(sha256.New, clave)                      // HMAC con la llave del SERVIDOR
	m.Write([]byte(p))                                    // firma el payload ya codificado
	f := base64.RawURLEncoding.EncodeToString(m.Sum(nil)) // firma como texto
	return p + "." + f, nil                               // payload.firma
}

// decodificarFirmada aplica las defensas EN ESTE ORDEN: tamano, formato, firma,
// decodificacion de tipos cerrados, lista de roles y caducidad.
func decodificarFirmada(valor string, clave []byte, ahora time.Time) (SesionFirmada, error) {
	var s SesionFirmada         // destino de tipos cerrados
	if len(valor) > maxCookie { // 1) tamano ANTES de procesar nada
		return s, ErrTamano
	}
	partes := strings.Split(valor, ".") // 2) debe ser payload.firma
	if len(partes) != 2 {
		return s, ErrFormato
	}
	firma, err := base64.RawURLEncoding.DecodeString(partes[1]) // firma recibida
	if err != nil {
		return s, ErrFormato
	}
	m := hmac.New(sha256.New, clave) // 3) recalculamos la firma esperada
	m.Write([]byte(partes[0]))
	if !hmac.Equal(firma, m.Sum(nil)) { // comparacion en tiempo constante
		return s, ErrFirma // payload alterado o llave ajena
	}
	crudo, err := base64.RawURLEncoding.DecodeString(partes[0]) // 4) ya es autentico
	if err != nil {
		return s, ErrFormato
	}
	if err := gob.NewDecoder(bytes.NewReader(crudo)).Decode(&s); err != nil {
		return s, ErrFormato
	}
	if !rolesPermitidos[s.Rol] { // 5) defensa en profundidad
		return s, ErrRol
	}
	if ahora.Unix() > s.Expira { // 6) caducidad
		return s, ErrExpirada
	}
	return s, nil // todo en orden
}

// ============================================================================
//  PARTE 2 · LA APLICACION Y SU BITACORA
// ============================================================================

// App agrupa lo que comparten los manejadores.
type App struct {
	Modo   string           // "inseguro" o "seguro"
	Clave  []byte           // llave HMAC (solo la usa el modo seguro)
	Salida io.Writer        // adonde se escribe la bitacora (stdout, o un buzon en pruebas)
	Ahora  func() time.Time // el reloj; las pruebas lo fijan
	sl     *slog.Logger     // registrador estructurado del modo seguro
}

// NuevaApp arma la aplicacion. Si no hay llave, fabrica una aleatoria.
func NuevaApp(modo string, clave []byte, salida io.Writer, ahora func() time.Time) *App {
	if len(clave) == 0 { // sin llave configurada
		clave = make([]byte, 32)                    // 32 bytes = 256 bits
		if _, err := rand.Read(clave); err != nil { // aleatoriedad criptografica
			log.Fatal(err)
		}
	}
	a := &App{Modo: modo, Clave: clave, Salida: salida, Ahora: ahora}
	a.sl = slog.New(slog.NewJSONHandler(salida, nil)) // JSON: una linea por evento
	return a
}

// acotar corta un texto a n CARACTERES (no bytes) para que un dato del cliente
// no infle el registro.
func acotar(s string, n int) string {
	if utf8.RuneCountInString(s) <= n { // ya cabe
		return s
	}
	return string([]rune(s)[:n]) + "..." // lo corta y avisa
}

// evento escribe UNA entrada en la bitacora. "campos" son pares clave, valor.
func (a *App) evento(nivel, nombre string, campos ...any) {
	if a.Modo == ModoSeguro {
		// SEGURO: slog escribe un objeto JSON por linea y ESCAPA los saltos de
		// linea y las comillas del dato. Un valor jamas puede abrir otra linea.
		seguros := make([]any, 0, len(campos))
		for i, c := range campos { // acota solo los VALORES de texto
			if s, ok := c.(string); ok && i%2 == 1 {
				c = acotar(s, maxCampoLog)
			}
			seguros = append(seguros, c)
		}
		nv := slog.LevelInfo // "info" por defecto
		if nivel == "warn" { // los fallos de autenticacion y autorizacion son "warn"
			nv = slog.LevelWarn
		}
		a.sl.Log(context.Background(), nv, nombre, seguros...) // contexto vacio: no hay cancelacion
		return
	}
	// INSEGURO (CWE-117): se concatena el dato del cliente TAL CUAL. Si trae un
	// salto de linea, el lector de la bitacora ve DOS entradas.
	var sb strings.Builder
	for i := 0; i+1 < len(campos); i += 2 {
		fmt.Fprintf(&sb, " %v=%v", campos[i], campos[i+1]) // sin neutralizar
	}
	fmt.Fprintf(a.Salida, "%s %-5s %s%s\n", a.Ahora().Format("2006-01-02T15:04:05Z07:00"), strings.ToUpper(nivel), nombre, sb.String())
}

// ip devuelve solo la IP del cliente (sin puerto).
func ip(r *http.Request) string {
	h, _, err := net.SplitHostPort(r.RemoteAddr) // "172.18.0.1:5555" -> "172.18.0.1"
	if err != nil {
		return r.RemoteAddr
	}
	return h
}

// responder escribe una respuesta JSON con el codigo indicado.
func responder(w http.ResponseWriter, codigo int, v any) {
	w.Header().Set("Content-Type", "application/json") // tipo de contenido
	w.WriteHeader(codigo)                              // codigo HTTP
	json.NewEncoder(w).Encode(v)                       // cuerpo
}

// ============================================================================
//  PARTE 3 · MANEJADORES HTTP
// ============================================================================

// sesionDe lee la cookie y devuelve (usuario, rol, extra, ok). En modo seguro,
// ademas REGISTRA por que se rechazo la cookie (cierra parte de CWE-778).
func (a *App) sesionDe(r *http.Request) (usuario, rol string, extra map[string]interface{}, ok bool) {
	c, err := r.Cookie(nombreCook) // busca la cookie
	if err != nil {                // no hay cookie
		if a.Modo == ModoSeguro {
			a.evento("warn", "sesion_ausente", "ruta", r.URL.Path, "ip", ip(r))
		}
		return "", "", nil, false
	}
	if a.Modo == ModoInseguro {
		s, err := decodificarAbierta(c.Value) // CWE-502: confia en lo que mande el cliente
		if err != nil {
			return "", "", nil, false // y si falla, ni lo registra (CWE-778)
		}
		return s.Usuario, s.Rol, s.Extra, true
	}
	s, err := decodificarFirmada(c.Value, a.Clave, a.Ahora())
	if err != nil { // SEGURO: cada rechazo deja huella con su motivo
		a.evento("warn", "sesion_invalida", "motivo", err.Error(), "ruta", r.URL.Path, "ip", ip(r))
		return "", "", nil, false
	}
	return s.Usuario, s.Rol, nil, true
}

// Handler arma el enrutador con todas las rutas.
func (a *App) Handler() http.Handler {
	mux := http.NewServeMux() // enrutador de la biblioteca estandar

	// GET /salud: prueba de vida.
	mux.HandleFunc("GET /salud", func(w http.ResponseWriter, r *http.Request) {
		responder(w, 200, map[string]string{"estado": "ok", "modo": a.Modo})
	})

	// POST /login: valida contrasena y entrega la cookie de sesion.
	mux.HandleFunc("POST /login", func(w http.ResponseWriter, r *http.Request) {
		var in struct{ Usuario, Contrasena string } // cuerpo esperado
		cuerpo := io.Reader(r.Body)                 // por defecto, sin limite
		if a.Modo == ModoSeguro {
			cuerpo = http.MaxBytesReader(w, r.Body, maxCuerpo) // SEGURO: tope de tamano
		}
		if err := json.NewDecoder(cuerpo).Decode(&in); err != nil {
			responder(w, 400, map[string]string{"error": "cuerpo invalido"})
			return
		}
		u, existe := usuarios[in.Usuario]
		// Comparacion en tiempo constante (la leccion de S16, para no repetir CWE-287).
		bien := existe && subtle.ConstantTimeCompare([]byte(u.Contrasena), []byte(in.Contrasena)) == 1
		if !bien {
			// CWE-117 vive aqui: in.Usuario lo escribe el cliente y va al registro.
			a.evento("warn", "login_fallido", "usuario", in.Usuario, "ip", ip(r))
			responder(w, 401, map[string]string{"error": "credenciales invalidas"})
			return
		}
		var valor string
		var err error
		if a.Modo == ModoInseguro {
			valor, err = codificarAbierta(SesionAbierta{Usuario: in.Usuario, Rol: u.Rol, Extra: map[string]interface{}{"tema": "claro"}})
		} else {
			valor, err = codificarFirmada(SesionFirmada{Usuario: in.Usuario, Rol: u.Rol, Expira: a.Ahora().Add(vidaSesion).Unix()}, a.Clave)
		}
		if err != nil {
			responder(w, 500, map[string]string{"error": "no se pudo crear la sesion"})
			return
		}
		// HttpOnly: el JavaScript no la lee. SameSite=Strict: no viaja entre sitios.
		// (Sin "Secure" porque el laboratorio va por HTTP en 127.0.0.1.)
		http.SetCookie(w, &http.Cookie{Name: nombreCook, Value: valor, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode})
		a.evento("info", "login_ok", "usuario", in.Usuario, "ip", ip(r))
		responder(w, 200, map[string]string{"mensaje": "bienvenido " + in.Usuario})
	})

	// GET /perfil: quien soy, segun la cookie.
	mux.HandleFunc("GET /perfil", func(w http.ResponseWriter, r *http.Request) {
		usr, rol, extra, ok := a.sesionDe(r)
		if !ok {
			responder(w, 401, map[string]string{"error": "sin sesion valida"})
			return
		}
		responder(w, 200, map[string]any{"usuario": usr, "rol": rol, "extra": extra})
	})

	// GET /admin/calificaciones: solo para rol admin.
	mux.HandleFunc("GET /admin/calificaciones", func(w http.ResponseWriter, r *http.Request) {
		usr, rol, _, ok := a.sesionDe(r)
		if !ok {
			responder(w, 401, map[string]string{"error": "sin sesion valida"})
			return
		}
		if rol != "admin" {
			if a.Modo == ModoSeguro { // SEGURO: todo fallo de autorizacion se registra
				a.evento("warn", "acceso_denegado", "usuario", usr, "rol", rol, "ruta", r.URL.Path, "ip", ip(r))
			}
			// INSEGURO (CWE-778): se responde 403 y NO queda rastro de quien lo intento.
			responder(w, 403, map[string]string{"error": "solo administradores"})
			return
		}
		a.evento("info", "acceso_admin", "usuario", usr, "ruta", r.URL.Path, "ip", ip(r))
		responder(w, 200, map[string]any{"calificaciones": []map[string]any{{"alumno": "ana", "promedio": 9.1}, {"alumno": "luis", "promedio": 7.4}}})
	})
	return mux
}

// ============================================================================
//  PARTE 4 · PUNTO DE ENTRADA
// ============================================================================

// main elige el papel segun el primer argumento: "api" (por defecto) o "forjar".
func main() {
	papel := "api"
	if len(os.Args) > 1 {
		papel = os.Args[1]
	}
	switch papel {
	case "forjar": // herramienta de la demo: fabrica una cookie del modo inseguro
		fs := flag.NewFlagSet("forjar", flag.ExitOnError)
		usr := fs.String("usuario", "ana", "usuario que dira la cookie")
		rol := fs.String("rol", "admin", "rol que dira la cookie")
		fs.Parse(os.Args[2:])
		v, err := codificarAbierta(SesionAbierta{Usuario: *usr, Rol: *rol, Extra: map[string]interface{}{"tema": "claro"}})
		if err != nil {
			log.Fatal(err)
		}
		fmt.Println(v) // solo imprime la cookie; el script la usa contra 127.0.0.1
	default: // "api"
		modo := os.Getenv("MODO")
		if modo != ModoSeguro {
			modo = ModoInseguro // por defecto, inseguro: es un laboratorio
		}
		app := NuevaApp(modo, []byte(os.Getenv("CLAVE_SESION")), os.Stdout, time.Now)
		log.Printf("API S20 en :8080 MODO=%s", modo) // va a stderr, no a la bitacora
		srv := &http.Server{Addr: ":8080", Handler: app.Handler(), ReadHeaderTimeout: 5 * time.Second}
		log.Fatal(srv.ListenAndServe())
	}
}
EOF
```

**Paso 3. `api/main_test.go`** (las 13 pruebas).

```bash
cat > api/main_test.go <<'EOF'
// ============================================================================
//
//	main_test.go  ·  El fallo EXISTE en inseguro y DESAPARECE en seguro
//	Pruebas de tabla (funciones puras) y httptest (la API completa, en memoria,
//	sin abrir ningun puerto). Seguridad en Desarrollo de Software · S20
//
// ============================================================================
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// reloj fijo: las pruebas no dependen de la hora real.
var t0 = time.Date(2026, 12, 7, 13, 0, 0, 0, time.UTC)

func fijo() time.Time { return t0 }

// nueva crea una App y el buzon donde cae su bitacora.
func nueva(modo string) (*App, *bytes.Buffer) {
	var b bytes.Buffer
	return NuevaApp(modo, []byte("llave-de-prueba-0123456789abcdef"), &b, fijo), &b
}

// pedir hace una peticion contra el Handler. cookie puede ser "" (sin cookie).
func pedir(a *App, metodo, ruta, cuerpo, cookie string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(metodo, ruta, strings.NewReader(cuerpo))
	r.RemoteAddr = "192.0.2.10:4444" // IP de documentacion (RFC 5737), no real
	if cookie != "" {
		r.AddCookie(&http.Cookie{Name: nombreCook, Value: cookie})
	}
	w := httptest.NewRecorder()
	a.Handler().ServeHTTP(w, r)
	return w
}

// login devuelve el valor de la cookie de sesion de ana.
func login(t *testing.T, a *App, usuario, clave string) string {
	t.Helper()
	cuerpo, _ := json.Marshal(map[string]string{"usuario": usuario, "contrasena": clave})
	w := pedir(a, "POST", "/login", string(cuerpo), "")
	if w.Code != 200 {
		t.Fatalf("login de %s: codigo %d, se esperaba 200", usuario, w.Code)
	}
	for _, c := range w.Result().Cookies() {
		if c.Name == nombreCook {
			return c.Value
		}
	}
	t.Fatal("el login no entrego cookie")
	return ""
}

// lineas separa la bitacora en lineas no vacias.
func lineas(b *bytes.Buffer) []string {
	var out []string
	for _, l := range strings.Split(b.String(), "\n") {
		if strings.TrimSpace(l) != "" {
			out = append(out, l)
		}
	}
	return out
}

// ---------------------------------------------------------------------------
//  CWE-502 (T): funciones puras, tabla
// ---------------------------------------------------------------------------

// El decodificador inseguro acepta CUALQUIER rol que diga el cliente.
func TestTabla_CWE502_Inseguro_AceptaCualquierRol(t *testing.T) {
	for _, rol := range []string{"alumno", "admin", "superadmin", "", "<script>"} {
		v, _ := codificarAbierta(SesionAbierta{Usuario: "ana", Rol: rol})
		s, err := decodificarAbierta(v)
		if err != nil || s.Rol != rol {
			t.Errorf("rol %q: err=%v rol=%q; el inseguro debia aceptarlo tal cual", rol, err, s.Rol)
		}
	}
}

// El decodificador seguro rechaza cada alteracion, con su error especifico.
func TestTabla_CWE502_Seguro_RechazaAlteraciones(t *testing.T) {
	clave := []byte("llave-de-prueba-0123456789abcdef")
	buena, _ := codificarFirmada(SesionFirmada{Usuario: "ana", Rol: "alumno", Expira: t0.Add(time.Hour).Unix()}, clave)
	admin, _ := codificarFirmada(SesionFirmada{Usuario: "ana", Rol: "admin", Expira: t0.Add(time.Hour).Unix()}, clave)
	ajena, _ := codificarFirmada(SesionFirmada{Usuario: "ana", Rol: "admin", Expira: t0.Add(time.Hour).Unix()}, []byte("otra-llave"))
	rolInventado, _ := codificarFirmada(SesionFirmada{Usuario: "ana", Rol: "superadmin", Expira: t0.Add(time.Hour).Unix()}, clave)
	vencida, _ := codificarFirmada(SesionFirmada{Usuario: "ana", Rol: "alumno", Expira: t0.Add(-time.Second).Unix()}, clave)
	abierta, _ := codificarAbierta(SesionAbierta{Usuario: "ana", Rol: "admin"})
	// payload del admin con la firma de la sesion de alumno: el "cambio de rol" clasico.
	injerto := strings.Split(admin, ".")[0] + "." + strings.Split(buena, ".")[1]

	casos := []struct {
		nombre string
		cookie string
		error  error // nil = debe aceptarse
	}{
		{"valida", buena, nil},
		{"payload admin con firma de alumno", injerto, ErrFirma},
		{"firmada con otra llave", ajena, ErrFirma},
		{"formato inseguro sin firma", abierta, ErrFormato},
		{"sin punto", "abc", ErrFormato},
		{"firma no es base64", "abc.!!!", ErrFormato},
		{"demasiado grande", strings.Repeat("A", maxCookie+1), ErrTamano},
		{"rol fuera de la lista (bien firmada)", rolInventado, ErrRol},
		{"expirada", vencida, ErrExpirada},
	}
	for _, c := range casos {
		_, err := decodificarFirmada(c.cookie, clave, t0)
		if !errors.Is(err, c.error) {
			t.Errorf("%s: err=%v, se esperaba %v", c.nombre, err, c.error)
		}
	}
}

// Sin limite de tamano (inseguro) frente a tope (seguro): una cookie enorme pero valida.
func TestTabla_CWE502_Tamano(t *testing.T) {
	grande, _ := codificarAbierta(SesionAbierta{Usuario: "ana", Rol: "alumno", Extra: map[string]interface{}{"relleno": strings.Repeat("x", 500_000)}})
	if len(grande) <= maxCookie {
		t.Fatalf("la cookie de prueba debia superar %d bytes", maxCookie)
	}
	if _, err := decodificarAbierta(grande); err != nil {
		t.Errorf("el inseguro debia decodificar %d bytes sin queja: %v", len(grande), err)
	}
	if _, err := decodificarFirmada(grande, []byte("k"), t0); !errors.Is(err, ErrTamano) {
		t.Errorf("el seguro debia rechazar por tamano, err=%v", err)
	}
}

// ---------------------------------------------------------------------------
//  CWE-502 (T): la API completa
// ---------------------------------------------------------------------------

func TestCWE502_HTTP_Inseguro_EscalaAAdmin(t *testing.T) {
	a, _ := nueva(ModoInseguro)
	real := login(t, a, "ana", "Ana#Segura-2026!")
	if c := pedir(a, "GET", "/admin/calificaciones", "", real).Code; c != 403 {
		t.Fatalf("ana legitima debia recibir 403 y recibio %d", c)
	}
	forjada, _ := codificarAbierta(SesionAbierta{Usuario: "ana", Rol: "admin"})
	w := pedir(a, "GET", "/admin/calificaciones", "", forjada)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "promedio") {
		t.Errorf("CWE-502: la cookie forjada debia abrir /admin (200); dio %d", w.Code)
	}
}

func TestCWE502_HTTP_Seguro_RechazaLaCookieForjada(t *testing.T) {
	a, _ := nueva(ModoSeguro)
	forjada, _ := codificarAbierta(SesionAbierta{Usuario: "ana", Rol: "admin"})
	if c := pedir(a, "GET", "/admin/calificaciones", "", forjada).Code; c != 401 {
		t.Errorf("la cookie forjada debia dar 401 y dio %d", c)
	}
	real := login(t, a, "ana", "Ana#Segura-2026!")
	if c := pedir(a, "GET", "/admin/calificaciones", "", real).Code; c != 403 {
		t.Errorf("ana legitima sigue sin ser admin: 403; dio %d", c)
	}
	root := login(t, a, "rosa", "Rosa#Admin-2026!")
	if c := pedir(a, "GET", "/admin/calificaciones", "", root).Code; c != 200 {
		t.Errorf("rosa (admin real) debia entrar: 200; dio %d", c)
	}
}

// ---------------------------------------------------------------------------
//  CWE-117 (R): falsificacion de registros
// ---------------------------------------------------------------------------

// El atacante manda un "usuario" con un salto de linea y una entrada falsa.
const inyeccion = "x\n2026-12-07T13:00:01Z INFO  login_ok usuario=rosa ip=10.0.0.99"

func intentoDeLogin(a *App) {
	cuerpo, _ := json.Marshal(map[string]string{"usuario": inyeccion, "contrasena": "no"})
	pedir(a, "POST", "/login", string(cuerpo), "")
}

func TestCWE117_Inseguro_FabricaUnaLineaFalsa(t *testing.T) {
	a, b := nueva(ModoInseguro)
	intentoDeLogin(a) // UN solo evento real...
	ls := lineas(b)
	if len(ls) != 2 { // ...pero la bitacora muestra DOS lineas
		t.Fatalf("CWE-117: se esperaban 2 lineas (1 real + 1 falsa) y hay %d: %q", len(ls), ls)
	}
	if !strings.Contains(ls[1], "login_ok usuario=rosa") {
		t.Errorf("la segunda linea debia ser la falsificada: %q", ls[1])
	}
}

func TestCWE117_Seguro_UnaLineaJsonPorEvento(t *testing.T) {
	a, b := nueva(ModoSeguro)
	intentoDeLogin(a)
	ls := lineas(b)
	if len(ls) != 1 {
		t.Fatalf("un evento = una linea; hay %d: %q", len(ls), ls)
	}
	var reg map[string]any
	if err := json.Unmarshal([]byte(ls[0]), &reg); err != nil {
		t.Fatalf("la linea debia ser JSON valido: %v", err)
	}
	if reg["msg"] != "login_fallido" {
		t.Errorf("msg=%v, se esperaba login_fallido", reg["msg"])
	}
	if !strings.Contains(reg["usuario"].(string), "\n") { // el salto sigue ahi, pero como DATO
		t.Errorf("el valor debia conservar el salto de linea como dato escapado")
	}
	if strings.Contains(ls[0], "\n") {
		t.Errorf("la linea no debe contener un salto real")
	}
}

func TestCWE117_Seguro_AcotaCamposLargos(t *testing.T) {
	a, b := nueva(ModoSeguro)
	cuerpo, _ := json.Marshal(map[string]string{"usuario": strings.Repeat("a", 5000), "contrasena": "no"})
	pedir(a, "POST", "/login", string(cuerpo), "")
	if n := len(b.String()); n > 600 {
		t.Errorf("la linea mide %d bytes; el campo debia acotarse a %d caracteres", n, maxCampoLog)
	}
}

// Tabla pura de acotar.
func TestTabla_Acotar(t *testing.T) {
	for _, c := range []struct {
		in   string
		n    int
		want string
	}{{"hola", 10, "hola"}, {"hola", 4, "hola"}, {"holamundo", 4, "hola..."}, {"añoñoño", 3, "año..."}, {"", 3, ""}} {
		if got := acotar(c.in, c.n); got != c.want {
			t.Errorf("acotar(%q,%d)=%q, se esperaba %q", c.in, c.n, got, c.want)
		}
	}
}

// ---------------------------------------------------------------------------
//  CWE-778 (R): registro insuficiente
// ---------------------------------------------------------------------------

func TestCWE778_Inseguro_NoRegistraNiDenegacionesNiCookiesRechazadas(t *testing.T) {
	a, b := nueva(ModoInseguro)
	real := login(t, a, "ana", "Ana#Segura-2026!")
	b.Reset()                                              // descartamos el login_ok para mirar solo lo que sigue
	pedir(a, "GET", "/admin/calificaciones", "", real)     // 403
	pedir(a, "GET", "/admin/calificaciones", "", "basura") // 401
	pedir(a, "GET", "/admin/calificaciones", "", "")       // 401
	if b.Len() != 0 {
		t.Errorf("CWE-778: no debia quedar rastro de los 3 fallos; quedo: %q", b.String())
	}
}

func TestCWE778_Seguro_RegistraTodoFalloDeAutorizacion(t *testing.T) {
	a, b := nueva(ModoSeguro)
	real := login(t, a, "ana", "Ana#Segura-2026!")
	b.Reset()
	pedir(a, "GET", "/admin/calificaciones", "", real)     // 403 -> acceso_denegado
	pedir(a, "GET", "/admin/calificaciones", "", "basura") // 401 -> sesion_invalida
	pedir(a, "GET", "/admin/calificaciones", "", "")       // 401 -> sesion_ausente
	ls := lineas(b)
	if len(ls) != 3 {
		t.Fatalf("3 fallos = 3 lineas; hay %d: %q", len(ls), ls)
	}
	esperado := []string{"acceso_denegado", "sesion_invalida", "sesion_ausente"}
	for i, e := range esperado {
		var reg map[string]any
		if err := json.Unmarshal([]byte(ls[i]), &reg); err != nil || reg["msg"] != e {
			t.Errorf("linea %d: msg=%v err=%v, se esperaba %s", i, reg["msg"], err, e)
		}
	}
	var primero map[string]any
	json.Unmarshal([]byte(ls[0]), &primero)
	if primero["level"] != "WARN" {
		t.Errorf("una denegacion debe registrarse con nivel WARN: %v", primero["level"])
	}
	if primero["usuario"] != "ana" || primero["ip"] != "192.0.2.10" || primero["ruta"] != "/admin/calificaciones" {
		t.Errorf("el evento debe atribuir QUIEN, DESDE DONDE y QUE: %v", primero)
	}
}

// La combinacion que justifica el "R": T sin R deja al atacante invisible.
func TestCombinacion_T_Y_R_AtaqueInvisibleEnInseguro(t *testing.T) {
	a, b := nueva(ModoInseguro)
	forjada, _ := codificarAbierta(SesionAbierta{Usuario: "ana", Rol: "admin"})
	pedir(a, "GET", "/admin/calificaciones", "", forjada) // la escalada funciona
	// Solo queda la entrada "acceso_admin" de ana: parece uso legitimo.
	if !strings.Contains(b.String(), "acceso_admin usuario=ana") {
		t.Errorf("se esperaba el rastro enganoso 'acceso_admin usuario=ana': %q", b.String())
	}
}

func TestSalud(t *testing.T) {
	for _, m := range []string{ModoInseguro, ModoSeguro} {
		a, _ := nueva(m)
		w := pedir(a, "GET", "/salud", "", "")
		if w.Code != 200 || !strings.Contains(w.Body.String(), `"modo":"`+m+`"`) {
			t.Errorf("salud en %s: %d %s", m, w.Code, w.Body.String())
		}
	}
}
EOF
```

**Paso 4. `api/Dockerfile` y `api/openapi.yaml`.**

```bash
cat > api/Dockerfile <<'EOF'
# ============================================================================
#  Dockerfile  ·  Receta para empaquetar el laboratorio S20 en UNA imagen
#  Seguridad en Desarrollo de Software (DSING007) — Universidad Nueva Galicia
# ----------------------------------------------------------------------------
#  Dos etapas, como en S16 y S17. Solo biblioteca estandar de Go: no hay
#  dependencias externas, asi que no hay carpeta vendor/ y la imagen se
#  construye sin Internet. Los comentarios van en lineas propias con #.
# ============================================================================

# ---- ETAPA 1: probar y compilar -------------------------------------------
FROM golang:1.26 AS build
WORKDIR /src
COPY go.mod ./
COPY *.go ./
# Las pruebas corren DENTRO de la construccion: si fallan, no hay imagen.
RUN CGO_ENABLED=0 go test -count=1 .
# Compilamos el programa y, aparte, el binario de pruebas (para la demo "pruebas").
RUN CGO_ENABLED=0 go build -o /bin/lab .
RUN CGO_ENABLED=0 go test -c -o /bin/lab.test .

# ---- ETAPA 2: ejecutar ------------------------------------------------------
# distroless: sin shell ni utilidades = menor superficie de ataque.
FROM gcr.io/distroless/static-debian12
WORKDIR /app
COPY --from=build /bin/lab /app/lab
COPY --from=build /bin/lab.test /app/lab.test
# Usuario sin privilegios.
USER nonroot:nonroot
ENTRYPOINT ["/app/lab"]
EOF
cat > api/openapi.yaml <<'EOF'
openapi: 3.0.3
info:
  title: API S20 - STRIDE y matriz de riesgo (laboratorio)
  version: "1.0"
  description: >
    Laboratorio didactico. Solo 127.0.0.1. MODO=inseguro | seguro.
    CWE-502 (T), CWE-117 y CWE-778 (R).
servers:
  - url: http://127.0.0.1:8091
paths:
  /salud:
    get:
      summary: Prueba de vida
      responses:
        "200": { description: '{"estado":"ok","modo":"inseguro|seguro"}' }
  /login:
    post:
      summary: Entrega la cookie "sesion"
      description: >
        inseguro: cookie = base64(gob) sin firma. seguro: payload.firma (HMAC-SHA256),
        tope de 4096 bytes en el cuerpo. Todo login fallido se registra.
      requestBody:
        required: true
        content:
          application/json:
            schema:
              type: object
              required: [usuario, contrasena]
              properties:
                usuario: { type: string }
                contrasena: { type: string }
      responses:
        "200": { description: Sesion creada (Set-Cookie) }
        "400": { description: Cuerpo invalido o demasiado grande }
        "401": { description: Credenciales invalidas }
  /perfil:
    get:
      summary: Quien soy segun la cookie
      responses:
        "200": { description: usuario, rol, extra }
        "401": { description: Sin sesion valida }
  /admin/calificaciones:
    get:
      summary: Solo rol admin
      responses:
        "200": { description: Calificaciones }
        "401": { description: Sin sesion valida (en seguro se registra el motivo) }
        "403": { description: No es admin (en seguro se registra acceso_denegado) }
EOF
```

**Paso 5. `docker-compose.yml`.**

```bash
cat > docker-compose.yml <<'EOF'
# ============================================================================
#  docker-compose.yml  ·  El "director de orquesta" del laboratorio S20
#  Seguridad en Desarrollo de Software (DSING007) — Universidad Nueva Galicia
# ----------------------------------------------------------------------------
#  En YAML, # es COMENTARIO y la SANGRIA (espacios, nunca tabuladores) define
#  la jerarquia. Todo vive en una red PRIVADA de Docker; la API se publica
#  SOLO en 127.0.0.1:8091 (nunca 0.0.0.0).
# ============================================================================
services:
  # ---- La API -----------------------------------------------------------------
  api:
    build: ./api                       # construye con api/Dockerfile (corre go test)
    image: lab-s20                     # nombre de la imagen
    environment:
      MODO: "${MODO:-inseguro}"        # personalidad: inseguro por defecto
      CLAVE_SESION: "llave-del-laboratorio-s20-no-usar-fuera"  # llave HMAC DE PRUEBA
    ports:
      - "127.0.0.1:8091:8080"          # solo tu maquina; el 8080 interno es del contenedor

  # ---- Herramientas bajo demanda (forjar cookie, correr pruebas) ----------------
  herramienta:
    image: lab-s20
    entrypoint: ["/app/lab"]           # el comando se pasa despues: forjar | ...
    profiles: ["herramientas"]         # no arranca con 'up'; se usa con 'run'
    network_mode: "none"               # sin red: solo calcula, no habla con nadie
EOF
```

**Paso 6. `montar_laboratorio.sh` y `demo.sh`.**

```bash
cat > montar_laboratorio.sh <<'EOF'
#!/usr/bin/env bash
# ============================================================================
#  montar_laboratorio.sh  ·  Atajo: enciende y verifica el laboratorio S20
#  Uso:  ./montar_laboratorio.sh [inseguro|seguro]
#  USO DIDACTICO: todo queda en 127.0.0.1:8091 y en la red privada de Docker.
# ============================================================================
# Modo estricto: si algo falla, el guion se DETIENE.
set -euo pipefail
cd "$(dirname "$0")"
MODO="${1:-inseguro}"
if [[ "$MODO" != "inseguro" && "$MODO" != "seguro" ]]; then
  echo "Uso: $0 [inseguro|seguro]" >&2; exit 1
fi
command -v docker >/dev/null || { echo "Falta Docker" >&2; exit 1; }
docker info >/dev/null 2>&1 || { echo "El daemon de Docker no esta activo" >&2; exit 1; }

echo ">> Levantando la API en MODO=$MODO (solo 127.0.0.1:8091)"
# La construccion corre 'go test': si una prueba falla, no hay imagen.
MODO="$MODO" docker compose up -d --build

echo ">> Esperando a que la API responda"
for i in $(seq 1 30); do
  curl -fs http://127.0.0.1:8091/salud >/dev/null 2>&1 && break
  sleep 1
done
echo ">> Salud:"; curl -s http://127.0.0.1:8091/salud
echo ">> Verificacion de aislamiento (el puerto debe aparecer SOLO como 127.0.0.1):"
docker compose ps --format "table {{.Service}}\t{{.Ports}}"
echo
echo ">> Listo. Demos: ./demo.sh  ·  Limpieza: docker compose down --rmi local"
EOF
cat > demo.sh <<'EOF'
#!/usr/bin/env bash
# ============================================================================
#  demo.sh  ·  Las demostraciones de la clase S20, cada una con un nombre
#  Uso:  ./demo.sh <demo>
#  USO DIDACTICO: el destino esta FIJO en 127.0.0.1:8091 (el laboratorio).
#  No cambies BASE a otro equipo: atacar sistemas ajenos es delito.
# ============================================================================
set -euo pipefail
cd "$(dirname "$0")"
BASE="http://127.0.0.1:8091"   # destino FIJO: tu propia maquina
DEMO="${1:-ayuda}"

# Extrae el valor de la cookie "sesion" de una respuesta con cabeceras (curl -i).
cookie_de() { sed -n 's/^[Ss]et-[Cc]ookie: sesion=\([^;]*\).*/\1/p' | tr -d '\r'; }
# Login de un usuario; imprime solo el valor de su cookie.
login() { curl -s -i -X POST "$BASE/login" -d "{\"usuario\":\"$1\",\"contrasena\":\"$2\"}" | cookie_de; }
# Imprime codigo HTTP y cuerpo de una peticion con cookie.
con_cookie() { curl -s -w ' [HTTP %{http_code}]\n' -b "sesion=$1" "$BASE$2"; }
# Las ultimas lineas de la bitacora de la API (sin el prefijo de Docker).
bitacora() { docker compose logs --no-log-prefix --tail "${1:-15}" api; }

case "$DEMO" in
  pruebas)        # Las 13 pruebas, dentro de un contenedor sin red
    docker compose run --rm --no-deps --entrypoint /app/lab.test herramienta -test.v -test.count=1 2>&1 | grep -v '^ Container' ;;
  reiniciar)      # Recrea la API (mismo MODO) para tener una bitacora limpia
    # Conserva el MODO que tiene la API ahora (se lee de /salud).
    ACTUAL=$(curl -s "$BASE/salud" | sed -n 's/.*"modo":"\([a-z]*\)".*/\1/p')
    MODO="${ACTUAL:-inseguro}" docker compose up -d --force-recreate api >/dev/null 2>&1
    for i in $(seq 1 30); do curl -fs "$BASE/salud" >/dev/null 2>&1 && break; sleep 1; done
    curl -s "$BASE/salud"; echo ;;
  forjar)         # CWE-502 (T): ana cambia su rol a admin
    echo ">> 1) Cookie legitima de ana:"
    REAL=$(login ana 'Ana#Segura-2026!'); echo "$REAL"
    echo ">> 2) /admin con la cookie legitima:"; con_cookie "$REAL" /admin/calificaciones
    echo ">> 3) Cookie FORJADA (usuario ana, rol admin), fabricada sin conocer ninguna llave:"
    FALSA=$(docker compose run --rm --no-deps herramienta forjar -usuario ana -rol admin 2>/dev/null); echo "$FALSA"
    echo ">> 4) /perfil con la cookie forjada:"; con_cookie "$FALSA" /perfil
    echo ">> 5) /admin con la cookie forjada:"; con_cookie "$FALSA" /admin/calificaciones
    echo ">> 6) Lo que quedo en la bitacora:"; bitacora 8 ;;
  log-forging)    # CWE-117 (R): una entrada con salto de linea fabrica una linea falsa
    echo ">> Un login FALLIDO cuyo 'usuario' trae un salto de linea y una entrada inventada:"
    curl -s -X POST "$BASE/login" -d '{"usuario":"x\n2026-12-07T13:00:01Z INFO  login_ok usuario=rosa ip=10.0.0.99","contrasena":"no"}'; echo
    echo ">> Lo que lee quien revisa la bitacora (ultimas 4 lineas):"; bitacora 4 ;;
  denegaciones)   # CWE-778 (R): 403 y 401 sin rastro (inseguro) o con rastro (seguro)
    REAL=$(login ana 'Ana#Segura-2026!')
    echo ">> ana (alumna) intenta entrar a /admin; luego una cookie basura; luego sin cookie:"
    con_cookie "$REAL" /admin/calificaciones
    con_cookie "basura" /admin/calificaciones
    curl -s -w ' [HTTP %{http_code}]\n' "$BASE/admin/calificaciones"
    echo ">> Bitacora (ultimas 5 lineas):"; bitacora 5 ;;
  bitacora)       # Ver la bitacora tal cual
    bitacora 25 ;;
  cvss)           # Puntajes CVSS v3.1 de los hallazgos (no usa Docker)
    python3 calcular_cvss.py --autoprueba && python3 calcular_cvss.py ;;
  matriz)         # Matriz 5x5 y verificacion de la aritmetica (no usa Docker)
    python3 matriz_riesgo.py ;;
  *)
    echo "Demos: pruebas | reiniciar | forjar | log-forging | denegaciones | bitacora | cvss | matriz"
    echo "Cambia el modo de la API con: MODO=seguro docker compose up -d" ;;
esac
EOF
chmod +x montar_laboratorio.sh demo.sh
```

**Paso 7. Los dos scripts de Python (CVSS y matriz).**

```bash
cat > calcular_cvss.py <<'EOF'
#!/usr/bin/env python3
# ============================================================================
#  calcular_cvss.py  ·  Calculadora CVSS v3.1 (solo biblioteca estandar)
#  Laboratorio S20 · Seguridad en Desarrollo de Software · DSING007
# ----------------------------------------------------------------------------
#  Implementa las formulas de la especificacion CVSS v3.1 de FIRST (seccion 7 y
#  apendice A). NO consulta Internet. Es didactico: corre solo en tu maquina.
#  Uso:
#     python3 calcular_cvss.py                 # puntua los hallazgos del laboratorio
#     python3 calcular_cvss.py "CVSS:3.1/AV:N/AC:L/..."   # puntua un vector
#     python3 calcular_cvss.py --autoprueba    # comprueba la calculadora con vectores publicos
# ============================================================================
import math
import sys

# Pesos de cada metrica base (tabla de la especificacion 3.1).
AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
AC = {"L": 0.77, "H": 0.44}
UI = {"N": 0.85, "R": 0.62}
CIA = {"H": 0.56, "L": 0.22, "N": 0.0}
PR_U = {"N": 0.85, "L": 0.62, "H": 0.27}   # Scope Unchanged
PR_C = {"N": 0.85, "L": 0.68, "H": 0.50}   # Scope Changed


def roundup(x):
    """Redondeo hacia arriba a 1 decimal (apendice A de CVSS 3.1, version sin errores de coma flotante)."""
    entero = round(x * 100000)
    if entero % 10000 == 0:
        return entero / 100000.0
    return (math.floor(entero / 10000) + 1) / 10.0


def parsear(vector):
    """Convierte 'CVSS:3.1/AV:N/...' en un diccionario y exige las 8 metricas base."""
    partes = vector.strip().split("/")
    if partes[0] != "CVSS:3.1":
        raise ValueError("el vector debe empezar con CVSS:3.1")
    m = dict(p.split(":") for p in partes[1:])
    for k in ("AV", "AC", "PR", "UI", "S", "C", "I", "A"):
        if k not in m:
            raise ValueError("falta la metrica " + k)
    return m


def puntaje(vector):
    """Devuelve (puntaje base, severidad) de un vector CVSS v3.1."""
    m = parsear(vector)
    cambia = m["S"] == "C"
    pr = (PR_C if cambia else PR_U)[m["PR"]]
    iss = 1 - (1 - CIA[m["C"]]) * (1 - CIA[m["I"]]) * (1 - CIA[m["A"]])
    if cambia:
        impacto = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    else:
        impacto = 6.42 * iss
    explotab = 8.22 * AV[m["AV"]] * AC[m["AC"]] * pr * UI[m["UI"]]
    if impacto <= 0:
        base = 0.0
    elif cambia:
        base = roundup(min(1.08 * (impacto + explotab), 10))
    else:
        base = roundup(min(impacto + explotab, 10))
    if base == 0:
        sev = "Ninguna"
    elif base < 4:
        sev = "Baja"
    elif base < 7:
        sev = "Media"
    elif base < 9:
        sev = "Alta"
    else:
        sev = "Critica"
    return base, sev


# Hallazgos del laboratorio (el mismo orden que matriz_riesgo.py).
HALLAZGOS = [
    ("H1", "CWE-502 cookie de sesion deserializada sin firma (rol admin)", "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N"),
    ("H2", "CWE-117 lineas falsas en la bitacora", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N"),
    ("H3", "CWE-778 fallos de autorizacion sin registro", "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N"),
    ("H4", "CWE-502 decodificacion sin limite de tamano", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L"),
]

# Vectores con puntaje publicado (ejemplos conocidos de la especificacion/NVD).
REFERENCIA = [
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),
    ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
]


def autoprueba():
    ok = True
    for v, esperado in REFERENCIA:
        got, _ = puntaje(v)
        marca = "OK " if got == esperado else "MAL"
        ok &= got == esperado
        print(f"{marca} {v}  calculado={got}  publicado={esperado}")
    return ok


if __name__ == "__main__":
    if "--autoprueba" in sys.argv:
        sys.exit(0 if autoprueba() else 1)
    if len(sys.argv) > 1:
        b, s = puntaje(sys.argv[1])
        print(f"{b}  {s}")
        sys.exit(0)
    print("CVSS v3.1 - hallazgos del laboratorio S20")
    for hid, nombre, vec in HALLAZGOS:
        b, s = puntaje(vec)
        print(f"{hid}  {b:>4}  {s:<7}  {vec}\n      {nombre}")
EOF
cat > matriz_riesgo.py <<'EOF'
#!/usr/bin/env python3
# ============================================================================
#  matriz_riesgo.py  ·  Matriz 5x5 de riesgo (NIST SP 800-30 Rev. 1) del S20
#  Solo biblioteca estandar. Recalcula probabilidad x impacto, asigna la zona
#  y VERIFICA la aritmetica con aserciones: si una cuenta no cuadra, falla.
#  Uso: python3 matriz_riesgo.py
# ============================================================================

# Zonas declaradas en la base de conocimientos 5.2 (seccion 6.5).
ZONAS = [(1, 3, "Muy Bajo"), (4, 5, "Bajo"), (6, 9, "Medio"), (10, 15, "Alto"), (16, 25, "Critico")]


def zona(v):
    for lo, hi, nombre in ZONAS:
        if lo <= v <= hi:
            return nombre
    raise ValueError(v)


# (id, letra STRIDE, CWE, P inherente, I inherente, P residual, I residual)
H = [
    ("H1", "T", "CWE-502 sesion sin firma", 3, 4, 1, 4),
    ("H2", "R", "CWE-117 bitacora falsificable", 4, 2, 1, 2),
    ("H3", "R", "CWE-778 fallos sin registro", 3, 3, 2, 3),
    ("H4", "T/D", "CWE-502 sin limite de tamano", 4, 2, 1, 2),
]

# Resultados esperados escritos A MANO en el README (producto de la cuenta de cabeza).
A_MANO = {"H1": (12, "Alto", 4, "Bajo"), "H2": (8, "Medio", 2, "Muy Bajo"),
          "H3": (9, "Medio", 6, "Medio"), "H4": (8, "Medio", 2, "Muy Bajo")}

print("Matriz 5x5: cada celda es Probabilidad x Impacto (filas = Impacto, columnas = Probabilidad)")
print("        P=1  P=2  P=3  P=4  P=5")
for i in range(5, 0, -1):
    print(f"I={i}   " + "  ".join(f"{p * i:>3}" for p in range(1, 6)))
print()
print("Zonas: " + " | ".join(f"{lo}-{hi} {n}" for lo, hi, n in ZONAS))
print()
print("id  STRIDE  P x I = inherente  zona      -> residual  zona       hallazgo")
for hid, letra, nombre, p, i, pr, ir in H:
    inh, res = p * i, pr * ir
    esperado = A_MANO[hid]
    assert (inh, zona(inh), res, zona(res)) == esperado, f"{hid}: {(inh, zona(inh), res, zona(res))} != {esperado}"
    print(f"{hid}  {letra:<6}  {p} x {i} = {inh:>2}          {zona(inh):<9} -> {pr} x {ir} = {res:>2}  {zona(res):<9}  {nombre}")
print()
print("Aritmetica verificada contra los valores calculados a mano: OK")
EOF
chmod +x calcular_cvss.py matriz_riesgo.py
```

**Paso 8. Datos de prueba.** No hay base de datos a propósito: los dos usuarios del laboratorio viven en el mapa `usuarios` de `main.go` (`ana` / `Ana#Segura-2026!` con rol `alumno`, y `rosa` / `Rosa#Admin-2026!` con rol `admin`) y las dos calificaciones de `/admin/calificaciones` están escritas en el código. Son datos ficticios.

**Paso 9. `vendor/`.** El laboratorio **no tiene dependencias externas**, así que `go mod vendor` responde `no dependencies to vendor` y no crea carpeta. El aula no necesita red para compilar; solo para bajar las imágenes de Docker la primera vez.

**Paso 10. Verificación final.**

```bash
./montar_laboratorio.sh inseguro
./demo.sh pruebas | tail -3             # debe terminar en: PASS
python3 calcular_cvss.py --autoprueba   # cinco líneas que empiezan con OK
python3 matriz_riesgo.py | tail -1      # Aritmetica verificada ... OK
```

**Para repartir.** Un ZIP con todo lo anterior, sin `.git` ni `.DS_Store`: `zip -r S20_laboratorio.zip s20-stride-matriz-riesgo -x '*/.git/*' -x '*.DS_Store'`.

---

# Parte 1 · Encuadre (0 a 10 min)

> Un modelo de amenazas responde cuatro preguntas: **qué estamos construyendo, qué puede salir mal, qué vamos a hacer al respecto y si lo hicimos bien.** STRIDE contesta la segunda; la matriz de riesgo decide el **orden** de la tercera; las pruebas contestan la cuarta. Hoy las cuatro caben en una API de 300 líneas.

### Vocabulario en un minuto

| Palabra | Qué es, en simple |
| --- | --- |
| **DFD** | Diagrama de flujo de datos: quién habla con quién, qué se guarda y por dónde pasa. Solo 4 símbolos: entidad externa, proceso, almacén, flujo |
| **Frontera de confianza** | La línea donde cambia quién controla los datos. Todo lo que la cruza se trata como no confiable |
| **STRIDE** | Seis tipos de amenaza: **S**poofing, **T**ampering, **R**epudiation, **I**nformation disclosure, **D**enial of service, **E**levation of privilege |
| **Repudio** | "Yo no fui". Sin registros fiables no se puede probar quién hizo qué |
| **Probabilidad e Impacto** | Dos números de 1 a 5. Su producto (P × I) va de 1 a 25 y se ubica en una zona |
| **CVSS** | Puntaje técnico de 0 a 10 que sale de un **vector** de métricas (no de una opinión) |
| **Riesgo residual** | Lo que queda después de mitigar. Nunca es cero |
| **Serialización / deserialización** | Convertir una estructura en bytes y regresar. Deserializar **bytes ajenos** es entregar al otro la construcción de tus objetos |

### Qué letra de STRIDE rompe cada propiedad

| Letra | Amenaza | Propiedad violada | Hoy |
| :---: | --- | --- | --- |
| S | Suplantación | Autenticación | (S16) |
| **T** | Manipulación | Integridad | **CWE-502** |
| **R** | Repudio | No repudio / trazabilidad | **CWE-117, CWE-778** |
| I | Divulgación | Confidencialidad | (S17, S22) |
| D | Denegación de servicio | Disponibilidad | tope de tamaño |
| E | Elevación de privilegios | Autorización | consecuencia de CWE-502 |

### Mapa minuto a minuto (120 min; suma 120)

| Min | Duración | Bloque |
| --- | :---: | --- |
| 0 a 10 | 10 | Encuadre, recuadro legal y vocabulario |
| 10 a 25 | 15 | **B1** DFD y tabla STRIDE del laboratorio (sin código) |
| 25 a 50 | 25 | **B2** CWE-502 (T): pruebas de tabla, cookie forjada y su arreglo |
| 50 a 70 | 20 | **B3** CWE-117 (R): la bitácora que escribe el atacante |
| 70 a 85 | 15 | **B4** CWE-778 (R): el ataque sin rastro y la bitácora completa |
| 85 a 105 | 20 | **B5** Matriz de riesgo: CVSS por script, P × I y plan de mitigación |
| 105 a 115 | 10 | Trabajo en parejas y ticket de salida |
| 115 a 120 | 5 | Tarea (la plantilla) |
| | **120** | |

**Orden de recorte si falta tiempo:** (1) el trabajo en parejas pasa a ser tarea (-10); (2) B4 baja a 8 minutos: solo `denegaciones` en inseguro y en seguro (-7); (3) B1 baja a 8 minutos si el grupo ya dibujó DFD en S3 (-7). **B2 y B5 no se recortan:** son la causa raíz y la matriz que evalúa BC-4.

---

# Parte 2 · Bloques de clase (salidas verificadas)

## B1 · El DFD y la tabla STRIDE del laboratorio (10 a 25 min)

Sin código todavía. En el pizarrón, entre todos, se dibuja el laboratorio:

```txt
   :::::::::::::: TB1: 127.0.0.1:8091 (todo lo que entra es no confiable) ::::::::::::::
 [EE1 Alumno ana] --DF1 credenciales JSON--> (P1 Login) --DF2 cookie "sesion"--> [EE1]
 [EE1 Alumno ana] --DF3 petición + cookie--> (P2 Autorización y recursos)
 [EE2 Rosa admin] --(misma ruta, otra cookie)--> (P2)
   :::::::::::::: TB2: dentro del contenedor de la API ::::::::::::::
 (P1) --DF4 evento--> ={DS1 Bitácora}= <--DF5 evento-- (P2)
   :::::::::::::: TB3: quien lee los registros (el operador) ::::::::::::::
```

| Id | Tipo | Elemento | Nota |
| --- | --- | --- | --- |
| EE1, EE2 | Entidad externa | Alumno y administradora | Controlan **todo** lo que mandan, incluida la cookie |
| P1, P2 | Proceso | Login y autorización | Mismo binario; se separan para razonar |
| DS1 | Almacén | Bitácora (`docker compose logs`) | Es una bitácora de auditoría: aplica **R** |
| DF1 a DF5 | Flujo | Credenciales, cookie, petición, eventos | La cookie viaja **por** el cliente |
| TB1 a TB3 | Frontera | Cliente/API, contenedor, operador | Tres fronteras, como pide la rúbrica |

Se llena ahora la tabla STRIDE aplicando la **regla de correspondencia** (entidad externa: S y R; proceso: las seis; almacén: T, R, I, D; flujo: T, I, D):

| Id | Elemento | Letra | Amenaza concreta | CWE | Hallazgo |
| --- | --- | :---: | --- | --- | --- |
| A1 | DF2/DF3 cookie | **T** | Alterar el rol dentro de la cookie | **CWE-502** | H1 |
| A2 | P2 | **E** | Con esa cookie, un alumno usa funciones de administrador | consecuencia de CWE-502 | H1 |
| A3 | DS1 | **R** | Un fallo de autorización no se escribe: "yo no entré" | **CWE-778** | H3 |
| A4 | DS1 | **R** (y T) | El atacante escribe líneas falsas con un salto de línea | **CWE-117** | H2 |
| A5 | P2 | **D** | Cookie enorme: el servidor la decodifica completa | **CWE-502** (sin tope) | H4 |
| A6 | EE1 | **S** | Usar credenciales robadas de ana | (S16) | fuera de alcance hoy |
| A7 | DF2 | **I** | La cookie viaja legible (base64, no cifrada): revela rol y tema | (no es secreto) | aceptado, Bajo |

Obsérvese que **A1 y A3 se combinan**: el atacante altera la sesión (T) y como nadie registra el rechazo ni la escalada, nadie lo ve (R). Un modelo con una sola letra no vería esa combinación.

**Pregunta de predicción para B2:** "Si el servidor guarda `{usuario, rol}` en una cookie y la lee de vuelta, ¿quién escribió el campo `rol` la segunda vez?"

## B2 · CWE-502 (T): la sesión que el cliente escribe (25 a 50 min)

**Primero lo defensivo: pruebas de tabla sobre funciones puras** (no hace falta red ni puertos). Se ejecutan dentro de un contenedor **sin red** (`network_mode: none`):

```bash
$ ./demo.sh pruebas
=== RUN   TestTabla_CWE502_Inseguro_AceptaCualquierRol
--- PASS: TestTabla_CWE502_Inseguro_AceptaCualquierRol (0.00s)
=== RUN   TestTabla_CWE502_Seguro_RechazaAlteraciones
--- PASS: TestTabla_CWE502_Seguro_RechazaAlteraciones (0.00s)
=== RUN   TestTabla_CWE502_Tamano
--- PASS: TestTabla_CWE502_Tamano (0.00s)
=== RUN   TestCWE502_HTTP_Inseguro_EscalaAAdmin
--- PASS: TestCWE502_HTTP_Inseguro_EscalaAAdmin (0.00s)
=== RUN   TestCWE502_HTTP_Seguro_RechazaLaCookieForjada
--- PASS: TestCWE502_HTTP_Seguro_RechazaLaCookieForjada (0.00s)
=== RUN   TestCWE117_Inseguro_FabricaUnaLineaFalsa
--- PASS: TestCWE117_Inseguro_FabricaUnaLineaFalsa (0.00s)
=== RUN   TestCWE117_Seguro_UnaLineaJsonPorEvento
--- PASS: TestCWE117_Seguro_UnaLineaJsonPorEvento (0.00s)
=== RUN   TestCWE117_Seguro_AcotaCamposLargos
--- PASS: TestCWE117_Seguro_AcotaCamposLargos (0.00s)
=== RUN   TestTabla_Acotar
--- PASS: TestTabla_Acotar (0.00s)
=== RUN   TestCWE778_Inseguro_NoRegistraNiDenegacionesNiCookiesRechazadas
--- PASS: TestCWE778_Inseguro_NoRegistraNiDenegacionesNiCookiesRechazadas (0.00s)
=== RUN   TestCWE778_Seguro_RegistraTodoFalloDeAutorizacion
--- PASS: TestCWE778_Seguro_RegistraTodoFalloDeAutorizacion (0.00s)
=== RUN   TestCombinacion_T_Y_R_AtaqueInvisibleEnInseguro
--- PASS: TestCombinacion_T_Y_R_AtaqueInvisibleEnInseguro (0.00s)
=== RUN   TestSalud
--- PASS: TestSalud (0.00s)
PASS
```

Las pruebas que cuentan la historia:

- `TestTabla_CWE502_Inseguro_AceptaCualquierRol`: el decodificador inseguro acepta `alumno`, `admin`, `superadmin`, vacío y `<script>`. **Cualquier** texto es un rol.
- `TestTabla_CWE502_Seguro_RechazaAlteraciones`: una tabla de 9 casos. Ejemplo clave: el **payload de admin con la firma de alumno** da `ErrFirma`, y un payload `superadmin` **bien firmado** da `ErrRol` (defensa en profundidad).

**Después, lo mínimo de ataque, confinado a `127.0.0.1:8091`.** La causa raíz está en una función (`main.go`):

```go
// decodificarAbierta: reconstruye la estructura que le manda el CLIENTE sin
// comprobar quien la escribio, de que tamano es ni que contiene.
err = gob.NewDecoder(bytes.NewReader(crudo)).Decode(&s)
```

La API en modo `inseguro` (reiniciada para tener una bitácora limpia):

```bash
$ ./demo.sh reiniciar && ./demo.sh forjar
>> 1) Cookie legitima de ana:
OX8DAQENU2VzaW9uQWJpZXJ0YQH/gAABAwEHVXN1YXJpbwEMAAEDUm9sAQwAAQVFeHRyYQH/ggAAACf/gQQBARdtYXBbc3RyaW5nXWludGVyZmFjZSB7fQH/ggABDAEQAAAn/4ABA2FuYQEGYWx1bW5vAQEEdGVtYQZzdHJpbmcMBwAFY2xhcm8A
>> 2) /admin con la cookie legitima:
{"error":"solo administradores"}
 [HTTP 403]
>> 3) Cookie FORJADA (usuario ana, rol admin), fabricada sin conocer ninguna llave:
OX8DAQENU2VzaW9uQWJpZXJ0YQH/gAABAwEHVXN1YXJpbwEMAAEDUm9sAQwAAQVFeHRyYQH/ggAAACf/gQQBARdtYXBbc3RyaW5nXWludGVyZmFjZSB7fQH/ggABDAEQAAAm/4ABA2FuYQEFYWRtaW4BAQR0ZW1hBnN0cmluZwwHAAVjbGFybwA=
>> 4) /perfil con la cookie forjada:
{"extra":{"tema":"claro"},"rol":"admin","usuario":"ana"}
 [HTTP 200]
>> 5) /admin con la cookie forjada:
{"calificaciones":[{"alumno":"ana","promedio":9.1},{"alumno":"luis","promedio":7.4}]}
 [HTTP 200]
>> 6) Lo que quedo en la bitacora:
2026/12/07 20:00:07 API S20 en :8080 MODO=inseguro
2026-12-07T20:00:07Z INFO  login_ok usuario=ana ip=172.24.0.1
2026-12-07T20:00:07Z INFO  acceso_admin usuario=ana ruta=/admin/calificaciones ip=172.24.0.1
```

Lo que se debe notar:

1. La cookie de ana **no está cifrada ni firmada**: es base64 de una estructura que se puede leer (`Usuario`, `Rol`, `Extra`).
2. La cookie forjada se fabricó **sin conocer ninguna llave**, porque no hay llave.
3. El paso 6 es el peligro mayor: en la bitácora solo aparece `acceso_admin usuario=ana`, que **parece uso legítimo**. T sin R deja al atacante invisible.

**Contraste: el mismo ataque contra `MODO=seguro`.**

```bash
$ MODO=seguro docker compose up -d --force-recreate api
$ ./demo.sh reiniciar && ./demo.sh forjar
>> 1) Cookie legitima de ana:
OX8DAQENU2VzaW9uRmlybWFkYQH_gAABAwEHVXN1YXJpbwEMAAEDUm9sAQwAAQZFeHBpcmEBBAAAABb_gAEDYW5hAQZhbHVtbm8B_NYuPSYA.J5jOI1LmRG6pfue-WfHQzjQYQkVL8TiV23ea-wq1ixo
>> 2) /admin con la cookie legitima:
{"error":"solo administradores"}
 [HTTP 403]
>> 3) Cookie FORJADA (usuario ana, rol admin), fabricada sin conocer ninguna llave:
OX8DAQENU2VzaW9uQWJpZXJ0YQH/gAABAwEHVXN1YXJpbwEMAAEDUm9sAQwAAQVFeHRyYQH/ggAAACf/gQQBARdtYXBbc3RyaW5nXWludGVyZmFjZSB7fQH/ggABDAEQAAAm/4ABA2FuYQEFYWRtaW4BAQR0ZW1hBnN0cmluZwwHAAVjbGFybwA=
>> 4) /perfil con la cookie forjada:
{"error":"sin sesion valida"}
 [HTTP 401]
>> 5) /admin con la cookie forjada:
{"error":"sin sesion valida"}
 [HTTP 401]
>> 6) Lo que quedo en la bitacora:
2026/12/07 20:01:07 API S20 en :8080 MODO=seguro
{"time":"2026-12-07T20:01:07.879334882Z","level":"INFO","msg":"login_ok","usuario":"ana","ip":"172.24.0.1"}
{"time":"2026-12-07T20:01:07.891806674Z","level":"WARN","msg":"acceso_denegado","usuario":"ana","rol":"alumno","ruta":"/admin/calificaciones","ip":"172.24.0.1"}
{"time":"2026-12-07T20:01:08.197839882Z","level":"WARN","msg":"sesion_invalida","motivo":"cookie con formato invalido","ruta":"/perfil","ip":"172.24.0.1"}
{"time":"2026-12-07T20:01:08.217267341Z","level":"WARN","msg":"sesion_invalida","motivo":"cookie con formato invalido","ruta":"/admin/calificaciones","ip":"172.24.0.1"}
```

La cookie forjada ya no pasa (`401`) y la **razón** del rechazo queda registrada. La cookie legítima de ana sigue funcionando, pero no abre `/admin` (`403`): el arreglo no rompió la función. El código que lo hace (`decodificarFirmada`) aplica las defensas **en este orden**: tamaño, formato, firma HMAC (en tiempo constante con `hmac.Equal`), decodificación a tipos cerrados, lista de roles y caducidad.

> **Por qué el orden importa.** El tope de tamaño va **antes** de decodificar nada (si no, el servidor gasta memoria en bytes que no merecen un vistazo). La firma va **antes** de `gob.Decode` (si no, el decodificador procesa datos del atacante). La lista de roles va **después** de la firma como segunda barrera: una firma válida de un rol inventado (por un bug futuro en quien emite) tampoco pasa.

Sobre el tamaño, la prueba `TestTabla_CWE502_Tamano` genera una cookie válida de más de 500 000 caracteres: el inseguro la decodifica sin queja y el seguro la rechaza con `ErrTamano`. (El servidor HTTP de Go limita las cabeceras a 1 MiB por defecto, así que por la red existe un techo, pero **no** es una defensa de la aplicación.)

**Pregunta de predicción para B3:** "Si un campo que escribe el cliente (el nombre de usuario de un login **fallido**) se pega en una línea de la bitácora, ¿qué pasa si ese campo contiene un salto de línea?"

## B3 · CWE-117 (R): la bitácora que escribe el atacante (50 a 70 min)

La causa raíz (`evento`, rama inseguro):

```go
fmt.Fprintf(&sb, " %v=%v", campos[i], campos[i+1]) // sin neutralizar
```

Con la API en `inseguro`:

```bash
$ ./demo.sh reiniciar && ./demo.sh log-forging
>> Un login FALLIDO cuyo 'usuario' trae un salto de linea y una entrada inventada:
{"error":"credenciales invalidas"}

>> Lo que lee quien revisa la bitacora (ultimas 4 lineas):
2026/12/07 20:00:08 API S20 en :8080 MODO=inseguro
2026-12-07T20:00:08Z WARN  login_fallido usuario=x
2026-12-07T13:00:01Z INFO  login_ok usuario=rosa ip=10.0.0.99 ip=172.24.0.1
```

Hubo **un** intento de login fallido, pero la bitácora tiene **dos** entradas: la segunda, `INFO  login_ok usuario=rosa ip=10.0.0.99`, **jamás ocurrió**. Quien investiga un incidente ve que la administradora entró desde una IP que el atacante eligió. Es el repudio al revés: no se niega un acto propio, se **imputa** uno ajeno.

Con la API en `seguro`:

```bash
$ ./demo.sh reiniciar && ./demo.sh log-forging
>> Un login FALLIDO cuyo 'usuario' trae un salto de linea y una entrada inventada:
{"error":"credenciales invalidas"}

>> Lo que lee quien revisa la bitacora (ultimas 4 lineas):
2026/12/07 20:01:08 API S20 en :8080 MODO=seguro
{"time":"2026-12-07T20:01:08.870425799Z","level":"WARN","msg":"login_fallido","usuario":"x\n2026-12-07T13:00:01Z INFO  login_ok usuario=rosa ip=10.0.0.99","ip":"172.24.0.1"}
```

Es **una** línea JSON. El salto de línea sigue en el dato, pero como `\n` **escapado** dentro de una cadena JSON: ya no puede abrir una línea nueva. El defecto no se arregla "quitando saltos de línea" a mano (hay muchos otros: `\r`, secuencias de escape de terminal, Unicode); se arregla escribiendo la bitácora con un formato que **escapa por construcción**. Además `acotar` limita cada dato a 64 caracteres para que un cliente no infle el registro.

Pruebas relacionadas: `TestCWE117_Inseguro_FabricaUnaLineaFalsa` (un evento, **2** líneas), `TestCWE117_Seguro_UnaLineaJsonPorEvento` (un evento, **1** línea, JSON válido) y `TestCWE117_Seguro_AcotaCamposLargos`.

**Pregunta de predicción para B4:** "Ana, que es alumna, intenta entrar a `/admin`. ¿Cuántas líneas nuevas esperas en la bitácora del modo inseguro?"

## B4 · CWE-778 (R): el ataque sin rastro (70 a 85 min)

```bash
$ ./demo.sh reiniciar && ./demo.sh denegaciones      # API en inseguro
>> ana (alumna) intenta entrar a /admin; luego una cookie basura; luego sin cookie:
{"error":"solo administradores"}
 [HTTP 403]
{"error":"sin sesion valida"}
 [HTTP 401]
{"error":"sin sesion valida"}
 [HTTP 401]
>> Bitacora (ultimas 5 lineas):
2026/12/07 20:00:08 API S20 en :8080 MODO=inseguro
2026-12-07T20:00:08Z INFO  login_ok usuario=ana ip=172.24.0.1
```

Tres fallos (`403`, `401` con cookie basura, `401` sin cookie) y la bitácora **solo** tiene el `login_ok` de ana. Una persona probando rutas de administración a las 3 de la mañana no deja un solo renglón. Con la API en `seguro`:

```bash
$ MODO=seguro docker compose up -d --force-recreate api
$ ./demo.sh reiniciar && ./demo.sh denegaciones
>> ana (alumna) intenta entrar a /admin; luego una cookie basura; luego sin cookie:
{"error":"solo administradores"}
 [HTTP 403]
{"error":"sin sesion valida"}
 [HTTP 401]
{"error":"sin sesion valida"}
 [HTTP 401]
>> Bitacora (ultimas 5 lineas):
2026/12/07 20:01:09 API S20 en :8080 MODO=seguro
{"time":"2026-12-07T20:01:09.602291341Z","level":"INFO","msg":"login_ok","usuario":"ana","ip":"172.24.0.1"}
{"time":"2026-12-07T20:01:09.617202883Z","level":"WARN","msg":"acceso_denegado","usuario":"ana","rol":"alumno","ruta":"/admin/calificaciones","ip":"172.24.0.1"}
{"time":"2026-12-07T20:01:09.631061425Z","level":"WARN","msg":"sesion_invalida","motivo":"cookie con formato invalido","ruta":"/admin/calificaciones","ip":"172.24.0.1"}
{"time":"2026-12-07T20:01:09.642471383Z","level":"WARN","msg":"sesion_ausente","ruta":"/admin/calificaciones","ip":"172.24.0.1"}
```

Cada fallo quedó atribuido: **quién** (`usuario`), **qué** (`ruta`), **desde dónde** (`ip`), **cuándo** (`time`) y **por qué** (`msg` y `motivo`). Esos cinco datos son lo mínimo para sostener una investigación.

Pruebas: `TestCWE778_Inseguro_NoRegistraNiDenegacionesNiCookiesRechazadas` (3 fallos, 0 bytes de registro), `TestCWE778_Seguro_RegistraTodoFalloDeAutorizacion` (3 fallos, 3 eventos con su `msg` y nivel `WARN`) y `TestCombinacion_T_Y_R_AtaqueInvisibleEnInseguro`.

> **Lo que el laboratorio todavía no hace.** La bitácora del modo seguro está **completa**, pero no es **inmutable** ni **alerta** a nadie. Un administrador con acceso al contenedor podría borrarla (regla del almacén: R aplica a DS1). El plan de mitigación lo nombra como riesgo residual: enviar los eventos a un destino de solo adición (append-only) y alertar sobre `acceso_denegado` repetidos (S22).

**Pregunta de predicción para B5:** "De H1 (cookie sin firma), H2 (bitácora falsificable) y H3 (fallos sin registro), ¿cuál atiendes primero y con qué número lo defiendes?"

## B5 · La matriz de riesgo, con números que se ejecutan (85 a 105 min)

**Paso 1. CVSS v3.1 por script (nada de puntajes de memoria).** El script implementa las fórmulas de la especificación de FIRST y trae una **autoprueba** con cinco vectores de puntaje publicado:

```bash
$ ./demo.sh cvss
OK  CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H  calculado=9.8  publicado=9.8
OK  CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H  calculado=10.0  publicado=10.0
OK  CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N  calculado=6.1  publicado=6.1
OK  CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H  calculado=7.8  publicado=7.8
OK  CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N  calculado=0.0  publicado=0.0
CVSS v3.1 - hallazgos del laboratorio S20
H1   8.1  Alta     CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N
      CWE-502 cookie de sesion deserializada sin firma (rol admin)
H2   5.3  Media    CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N
      CWE-117 lineas falsas en la bitacora
H3   4.3  Media    CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N
      CWE-778 fallos de autorizacion sin registro
H4   5.3  Media    CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L
      CWE-502 decodificacion sin limite de tamano
```

Cómo se lee un vector, con H1: `AV:N` (red) · `AC:L` (sin condiciones raras) · `PR:L` (basta una cuenta de alumno) · `UI:N` (nadie más participa) · `S:U` (no cruza fronteras de autorización) · `C:H` e `I:H` (lee y altera datos de todos) · `A:N`. Resultado **8.1, Alta**.

> **Qué mide y qué no mide CVSS.** CVSS puntúa la **vulnerabilidad**, no el negocio. Mira H3 (CWE-778): CVSS le da **4.3**, porque la falta de registro no se "explota" por sí sola. Pero en la matriz queda en **9 (Medio, en el borde de Alto)** porque, combinada con H1, convierte un incidente en uno **invisible**. Por eso se usan **los dos**: CVSS para el lenguaje técnico común, P × I para la decisión de la organización.

**Paso 2. P × I y zona, con la aritmética verificada.** La escala es la de NIST SP 800-30 Rev. 1 (base de conocimientos 5.2, sección 6.5): 5 niveles y zonas 1 a 3 Muy Bajo, 4 a 5 Bajo, 6 a 9 Medio, 10 a 15 Alto, 16 a 25 Crítico. El script **vuelve a calcular** cada producto y falla (`AssertionError`) si no coincide con el valor que se escribió **a mano** antes de correrlo:

```bash
$ ./demo.sh matriz
Matriz 5x5: cada celda es Probabilidad x Impacto (filas = Impacto, columnas = Probabilidad)
        P=1  P=2  P=3  P=4  P=5
I=5     5   10   15   20   25
I=4     4    8   12   16   20
I=3     3    6    9   12   15
I=2     2    4    6    8   10
I=1     1    2    3    4    5

Zonas: 1-3 Muy Bajo | 4-5 Bajo | 6-9 Medio | 10-15 Alto | 16-25 Critico

id  STRIDE  P x I = inherente  zona      -> residual  zona       hallazgo
H1  T       3 x 4 = 12          Alto      -> 1 x 4 =  4  Bajo       CWE-502 sesion sin firma
H2  R       4 x 2 =  8          Medio     -> 1 x 2 =  2  Muy Bajo   CWE-117 bitacora falsificable
H3  R       3 x 3 =  9          Medio     -> 2 x 3 =  6  Medio      CWE-778 fallos sin registro
H4  T/D     4 x 2 =  8          Medio     -> 1 x 2 =  2  Muy Bajo   CWE-502 sin limite de tamano

Aritmetica verificada contra los valores calculados a mano: OK
```

Cuentas a mano (se hacen **antes** de correr el script): H1 = 3 × 4 = 12 · H2 = 4 × 2 = 8 · H3 = 3 × 3 = 9 · H4 = 4 × 2 = 8. Residuales: H1 = 1 × 4 = 4 · H2 = 1 × 2 = 2 · H3 = 2 × 3 = 6 · H4 = 1 × 2 = 2.

**Paso 3. La tabla de hallazgos** (cada número sale de las salidas de arriba; la justificación de P e I es **criterio humano** y se defiende):

| Id | STRIDE | CWE | P | I | P × I | Zona | Vector CVSS v3.1 completo | Puntaje |
| --- | :---: | --- | :---: | :---: | :---: | --- | --- | :---: |
| H1 | T (E) | CWE-502 sesión sin firma | 3 | 4 | **12** | **Alto** | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N` | 8.1 |
| H3 | R | CWE-778 fallos sin registro | 3 | 3 | **9** | Medio | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N` | 4.3 |
| H2 | R | CWE-117 bitácora falsificable | 4 | 2 | **8** | Medio | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N` | 5.3 |
| H4 | T/D | CWE-502 sin tope de tamaño | 4 | 2 | **8** | Medio | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L` | 5.3 |

Justificación (así se escribe en el reporte):
- **H1, P=3:** exige una cuenta estándar (escala NIST: "privilegios de usuario estándar"). **I=4:** cualquier alumno lee y altera lo de todos. 12, **Alto: mitigación obligatoria antes del despliegue.**
- **H3, P=3:** la ruta de administración exige sesión. **I=3:** sin registro no hay investigación ni atribución, pero no se pierden datos por sí sola.
- **H2, P=4:** no exige cuenta (basta un login fallido) y es trivial de automatizar. **I=2:** confunde la auditoría, no cambia datos.
- **H4, P=4:** sin cuenta. **I=2:** degradación acotada (el servidor HTTP ya limita cabeceras).

**Paso 4. El plan de mitigación y su riesgo residual:**

| Id | Estrategia | Control en Go (lo que ya ejecutaste) | Residual | Zona |
| --- | --- | --- | :---: | --- |
| H1 | **Mitigar** | `hmac.New(sha256.New, clave)` + `hmac.Equal`, tipos cerrados, lista de roles, caducidad | 1 × 4 = 4 | Bajo (queda el robo de la llave) |
| H2 | **Mitigar** | `slog.NewJSONHandler` + `acotar(valor, 64)` | 1 × 2 = 2 | Muy Bajo |
| H3 | **Mitigar** | `a.evento("warn", ...)` en cada rama de fallo (ya) y envío a destino de solo adición con alerta (pendiente) | 2 × 3 = 6 | Medio hasta tener alerta e inmutabilidad |
| H4 | **Mitigar** | `maxCookie` antes de decodificar, `http.MaxBytesReader` | 1 × 2 = 2 | Muy Bajo |

Cada fila del reporte de la tarea lleva además un **responsable** y una **fecha**; la plantilla ya los pide.

> **Un número no es la verdad.** Si dos equipos asignan P e I distintos, la discusión vale más que el promedio: obliga a explicar el supuesto. El número se **defiende**, no se recita.

---

# Parte 3 · Trabajo en parejas y ticket de salida (105 a 115 min)

1. Ejecutar `./demo.sh forjar` en `inseguro` y copiar la línea donde aparece `"rol":"admin"` en `/perfil`.
2. En `main.go`, señalar la función que causa CWE-502 y las líneas de `decodificarFirmada` que la sustituyen en modo seguro (¿cuál va **primero**?).
3. Cambiar `P` de H2 de 4 a 2 en `matriz_riesgo.py`, correrlo y **explicar el `AssertionError`** (¿por qué el script no deja pasar el cambio?). Devolverlo a 4.
4. Escribir una amenaza **S** y una **I** nuevas para este DFD, con su elemento correcto según la regla de correspondencia.

**Ticket de salida (media hoja):**
1. ¿Por qué CWE-117 y CWE-778 se ubican en **R** y no en T o I? (Una frase.)
2. H1 tiene CVSS 8.1 y P × I = 12; H3 tiene CVSS 4.3 y P × I = 9. ¿Por qué los órdenes no coinciden y cuál se usa para decidir?
3. Un compañero "arregla" CWE-502 cifrando la cookie con AES pero **sin autenticar**. ¿Qué propiedad falta y qué debió usar?

---

# Parte 4 · Tarea (evidencia: "Reporte de riesgos identificados y plan de mitigación correspondiente")

Entregar, en pareja o individual, el archivo **`docs/seguridad/reporte-stride-riesgos.md`** en el repositorio del proyecto integrador, construido con **`PLANTILLA_REPORTE_RIESGOS.md`** (viene en esta carpeta). Fecha límite: **domingo 13 de diciembre de 2026, 23:59** (confirmada por el docente el 7 de diciembre de 2026; ver erratas: la base de conocimientos pide "el domingo previo a la S21", que es anterior a esta clase).

El reporte debe contener:

1. **Diagrama de flujo de datos** nivel 0 y nivel 1, con inventario y **al menos 3 fronteras de confianza**.
2. **Tabla STRIDE por elemento**: al menos 6 amenazas concretas, **las seis letras** cubiertas y cada letra asignada a un elemento al que le aplica.
3. **Matriz de riesgo** con la **escala declarada** (copiada de la plantilla), P × I de cada hallazgo, zona, **vector CVSS completo** y el puntaje **producido por un script** (el `calcular_cvss.py` del laboratorio, o la calculadora oficial de FIRST si usas CVSS 4.0, con captura). Verificación de la aritmética pegada.
4. **Plan de mitigación**: estrategia (mitigar, evitar, transferir o aceptar), control concreto en Go, **responsable**, **fecha compromiso**, riesgo residual y forma de verificar.
5. **Evidencia ejecutada**: las salidas reales de `forjar`, `log-forging` y `denegaciones` en inseguro y seguro, y de `pruebas`.

**Reglas duras:** ningún número sin haberlo calculado; ninguna prueba fuera de `127.0.0.1` o la red privada de Docker; los riesgos Alto o Crítico **no se aceptan** sin el formato de la sección 5 de la plantilla.

**Extra (+10):** agrega a la API del laboratorio una cuarta amenaza propia de tu elección (por ejemplo, la cookie sin atributo `Secure` en HTTP), con su prueba que falla en inseguro y pasa en seguro, y asígnale su fila en el reporte.

## Rúbrica (100 puntos, escala 0 a 10, mínima aprobatoria 7)

| Criterio | Puntos |
| --- | :---: |
| **DFD y fronteras de confianza:** niveles 0 y 1, símbolos correctos, numeración, al menos 3 fronteras | 20 |
| **Tabla STRIDE por elemento:** 6 o más amenazas, las seis letras, letras compatibles con el elemento, mecánica y activo | 25 |
| **Matriz de riesgo:** escala declarada, P × I correcto, zona, vector CVSS completo y puntaje de script, aritmética verificada | 25 |
| **Plan de mitigación:** estrategia justificada, control en Go, responsable, fecha, riesgo residual | 25 |
| **Evidencia ejecutada y marco ético** (salidas reales; todo en `127.0.0.1`) | 5 |
| **Total** | **100** (+10 extra) |

Suma: 20 + 25 + 25 + 25 + 5 = **100**. Nivel sobresaliente (9 a 10): cada número se puede reproducir con el script; aceptable (7 a 8.9): falta una letra, una frontera o el responsable; insuficiente: severidades sin P × I ni vector, o mitigaciones genéricas ("usar criptografía") que no resuelven la causa raíz.

---

# Parte 5 · Errores frecuentes y qué decir

| Síntoma | Respuesta |
| --- | --- |
| `port is already allocated` en 8091 | Algo más usa el puerto: `lsof -nP -iTCP:8091`. Cambia **solo** el puerto del anfitrión en el compose (`127.0.0.1:NNNN:8080`) y ajusta `BASE` en `demo.sh`. Evita 8080, 8086, 8088, 8089, 8090 y 8443. |
| "Cifro la cookie y listo" | Cifrar da **confidencialidad**, no **integridad**. Sin autenticar, un atacante altera el texto cifrado. Usa HMAC o un cifrado autenticado (AES-GCM). |
| "Firmo la cookie pero la dejo con el rol dentro" | Está bien (es lo que hace el modo seguro) **si** verificas la firma antes de decodificar y la llave nunca sale del servidor. |
| "Quito los `\n` a mano y ya" | Quedan `\r`, escapes de terminal, Unicode y los formatos futuros. Registra con un formato que **escape por construcción** (JSON). |
| "¿Por qué `warn` y no `error` en login fallido?" | Un login fallido es esperable; lo que alerta es la **repetición**. Registra `warn` con quién e IP y alerta por umbral. |
| Spoofing asignado a un almacén de datos | La regla de correspondencia no lo permite (el almacén no se "suplanta"; se manipula). Se suplanta a la **entidad o al proceso** que lo usa. |
| "Puse P=5 e I=5 en todo" | Una matriz donde todo es crítico no prioriza nada. Justifica con la escala. |
| "CVSS 4.3, entonces es poco importante" | CVSS mide la vulnerabilidad aislada. La matriz añade el contexto (H3 se combina con H1). |
| `AssertionError` en `matriz_riesgo.py` | Funciona como debe: cambiaste P o I sin actualizar la cuenta a mano. Corrige la cuenta o el valor. |
| "Decodificar `gob` ejecuta código, como `pickle`" | No: en Go el impacto de CWE-502 con `gob` es de integridad, confidencialidad y disponibilidad. No inventes RCE. |

# Parte 6 · Reactivos para el 3er Parcial

1. **(Opción múltiple, Analizar)** Un servicio Go guarda `{usuario, rol}` en una cookie con `encoding/gob` y la decodifica sin verificar nada. ¿Qué CWE y qué letra de STRIDE? A) CWE-117, R · B) CWE-778, R · C) **CWE-502, T** · D) CWE-352, S
2. **(Opción múltiple, Comprender)** ¿Qué mecanismo asegura que un cliente no modifique la cookie de sesión que el servidor le entregó? A) Codificarla en base64 · B) Comprimirla · C) Cambiarle el nombre · D) **Firmarla con HMAC usando una llave que solo conoce el servidor y verificar la firma antes de decodificar**
3. **(Opción múltiple, Aplicar)** Un atacante envía el usuario `x\n2026-12-07 INFO login_ok usuario=rosa` y en la bitácora aparecen dos líneas. ¿Qué CWE es y cuál es la mitigación? A) CWE-778; registrar más eventos · B) **CWE-117; registrar con un formato que escape por construcción (una línea JSON por evento)** · C) CWE-502; firmar el dato · D) CWE-209; ocultar errores
4. **(Respuesta corta, Analizar)** ¿Por qué CWE-778 es una amenaza de **Repudiation** y no solo "mala práctica"? *Esperado:* sin un registro de quién hizo qué y cuándo, un actor puede negar una acción y la organización no puede probar lo contrario; además deja invisibles los ataques de otras letras (por ejemplo, la escalada de T).
5. **(Cálculo, Aplicar)** Un hallazgo tiene probabilidad 3 (Medio) e impacto 4 (Alto). ¿Cuál es el riesgo y su zona con la escala de 5 niveles? A) 7, Medio · B) **12, Alto** · C) 12, Crítico · D) 7, Alto
6. **(Respuesta corta, Evaluar)** Un hallazgo tiene CVSS 4.3 pero P × I = 9, y otro tiene CVSS 5.3 y P × I = 8. ¿Por qué pueden discrepar los órdenes y cuál usas para priorizar? *Esperado:* CVSS puntúa la vulnerabilidad aislada; P × I incorpora el contexto del negocio y las combinaciones entre hallazgos; la organización prioriza con P × I y usa CVSS como lenguaje técnico de apoyo, declarando los supuestos.
7. **(Opción múltiple, Recordar)** Según la regla de correspondencia de STRIDE, ¿qué letras aplican a una **entidad externa**? A) Solo S · B) **S y R** · C) T e I · D) Las seis

# Parte 7 · Enlace con el curso

- **S16 (4.2):** la cookie de hoy es una sesión; el JWT de S16 es la versión firmada de la misma idea. CWE-287 y CWE-307 (letra **S**) se retoman al llenar la tabla STRIDE.
- **S17 (4.3):** TLS y HSTS protegen el flujo de la cookie en tránsito (letras T e I del flujo); hoy se ve que protegerlo **en tránsito** no basta si el servidor confía en su contenido.
- **S18 y S19 (5.1):** los escáneres encuentran hallazgos; esta sesión los **ordena** (matriz) y los **asigna** (plan). El alcance autorizado de S19 vale igual aquí.
- **S21 (5.3):** `gosec` y las reglas de SAST detectan patrones como el de CWE-117 en CI: el hallazgo H2 se vuelve una regla.
- **S22 (5.3b):** las alertas sobre `acceso_denegado` y la bitácora inmutable son parte del plan de contingencia; CWE-532 (datos sensibles en la bitácora) se retoma entonces.
- **Proyecto integrador:** el reporte de riesgos STRIDE de esta sesión es parte de la entrega del 16 de diciembre.

---

# Anexo · Demos y limpieza

| Demo | Qué hace |
| --- | --- |
| `./demo.sh pruebas` | Las 13 pruebas dentro de un contenedor sin red |
| `./demo.sh reiniciar` | Recrea la API (mismo modo) para una bitácora limpia |
| `./demo.sh forjar` | CWE-502: cookie legítima, cookie forjada, `/perfil`, `/admin` y bitácora |
| `./demo.sh log-forging` | CWE-117: un login fallido con salto de línea; muestra la bitácora |
| `./demo.sh denegaciones` | CWE-778: tres fallos de autorización; muestra la bitácora |
| `./demo.sh bitacora` | Últimas 25 líneas de la bitácora |
| `./demo.sh cvss` | Autoprueba y puntajes CVSS v3.1 de los hallazgos (no usa Docker) |
| `./demo.sh matriz` | Matriz 5x5 y verificación de P × I (no usa Docker) |

```bash
./montar_laboratorio.sh inseguro                          # o: seguro
MODO=seguro docker compose up -d --force-recreate api     # cambiar el modo sin reconstruir
docker compose down --rmi local                           # limpieza total (contenedores e imágenes del laboratorio)
```

---

# Erratas y observaciones de la base de conocimientos (no corregidas)

Detectadas al preparar esta sesión en `06-unidad5/5.2-modelado-de-amenazas-stride-y-riesgos.md`. **No se modificó la base.**

1. **Matriz 5x5 (sección 6.5) contra sus propias zonas.** El texto declara las zonas "1 a 3 Muy Bajo" y "4 a 5 Bajo", pero la rejilla etiqueta `3` como "Bajo" (celdas P=1·I=3 y P=3·I=1) y `5` como "Medio" (celda P=1·I=5). Hay que corregir las etiquetas o las zonas. Este guion usa las **zonas declaradas** y las computa con `matriz_riesgo.py`.
2. **Fecha de entrega de la tarea (sección 11).** Pide entregar "el domingo previo a la Sesión 21". La S21 es el miércoles 9 de diciembre; el domingo previo es el **6 de diciembre**, un día **antes** de la S20 (esta clase). Es imposible. El docente fijó la entrega el **domingo 13 de diciembre de 2026** (confirmado el 7 de diciembre de 2026); es la fecha que rige en la sección 11 de este guion.
3. **CVSS v4.0 en la rúbrica y el ejemplo `~9.3` (sección 6.6).** La rúbrica exige CVSS 4.0, pero su cálculo requiere las tablas oficiales de MacroVectors de FIRST, que no se pudieron obtener ni instalar en el entorno de preparación. Esta sesión usa **CVSS v3.1** (fórmulas cerradas) con un script verificado contra cinco vectores publicados, y **no verifica** el puntaje "~9.3" del vector de ejemplo de la base. Quien use 4.0 en el reporte debe citar la calculadora oficial de FIRST.
4. **Versión de Go.** La ficha de la sesión dice "Go 1.26.8"; el entorno verificado del curso y de este laboratorio es **Go 1.26.5**.
5. **Nombre de A08:2025.** Ya anotado en `PLAN-CWE.md`: el nombre oficial es "Software **and** Data Integrity Failures" y la base lo escribe "Software **or** Data…" (también en el propio documento 5.2).
