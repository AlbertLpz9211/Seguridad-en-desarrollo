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
