// ============================================================================
//  main.go  ·  Laboratorio S22: contingencia y repaso de U4-U5
//  Seguridad en Desarrollo de Software (DSING007) — Universidad Nueva Galicia
// ----------------------------------------------------------------------------
//  "Mesa de ayuda": una API de tickets con CUATRO debilidades, elegidas por
//  MODO. Las cuatro son incidentes que activan el plan de contingencia.
//
//    CWE-532   datos sensibles en la bitacora
//    CWE-248   panico no capturado en una goroutine -> el proceso MUERE
//    CWE-754   no se comprueba la condicion excepcional que lo provoca
//    CWE-79    XSS reflejado en el panel (repaso de 4.1)
//    CWE-352   CSRF al cerrar un ticket   (repaso de 4.1)
//
//  MODO=inseguro -> las cuatro presentes
//  MODO=seguro   -> las cuatro mitigadas
// ============================================================================

package main

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	htmlplantilla "html/template"
	"io"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

var inseguro bool

// ---- Modelo -----------------------------------------------------------------

// Ticket es un reporte de la mesa de ayuda.
type Ticket struct {
	ID       int    `json:"id"`
	Asunto   string `json:"asunto"`
	Estado   string `json:"estado"`
	Alumno   string `json:"alumno"`
	Atendido string `json:"atendido_por,omitempty"`
}

type mesa struct {
	mu      sync.Mutex
	tickets map[int]*Ticket
	// sesion mapea el valor de la cookie 'sesion' al usuario.
	sesion map[string]string
	// csrf mapea el usuario a su token anti-CSRF (solo en modo seguro).
	csrf map[string]string
}

func main() {
	modo := strings.ToLower(strings.TrimSpace(os.Getenv("MODO")))
	switch modo {
	case "", "inseguro":
		inseguro = true
	case "seguro":
		inseguro = false
	default:
		log.Fatalf("MODO debe ser 'inseguro' o 'seguro', llego %q", modo)
	}

	m := &mesa{
		tickets: map[int]*Ticket{
			9001: {ID: 9001, Asunto: "No puedo entrar a la plataforma", Estado: "abierto", Alumno: "ana.ramirez"},
			9002: {ID: 9002, Asunto: "Error al subir la tarea", Estado: "abierto", Alumno: "luis.mendoza"},
			9003: {ID: 9003, Asunto: "Cambio de correo institucional", Estado: "abierto", Alumno: "carmen.ortiz"},
		},
		sesion: map[string]string{},
		csrf:   map[string]string{},
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /salud", m.salud)
	mux.HandleFunc("POST /api/sesion", m.abrirSesion)
	mux.HandleFunc("GET /api/tickets", m.listarTickets)
	mux.HandleFunc("POST /api/tickets/{id}/cerrar", m.cerrarTicket)
	mux.HandleFunc("POST /api/tickets/{id}/notificar", m.notificar)
	mux.HandleFunc("GET /panel", m.panel)

	servidor := &http.Server{
		Addr:              ":8080",
		Handler:           m.trazar(mux),
		ReadHeaderTimeout: 5 * time.Second,
	}
	log.Printf("mesa de ayuda escuchando en :8080 (MODO=%s)", etiquetaModo())
	log.Fatal(servidor.ListenAndServe())
}

func etiquetaModo() string {
	if inseguro {
		return "inseguro"
	}
	return "seguro"
}

func responder(w http.ResponseWriter, codigo int, cuerpo any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(codigo)
	_ = json.NewEncoder(w).Encode(cuerpo)
}

func fallo(w http.ResponseWriter, codigo int, mensaje string) {
	responder(w, codigo, map[string]string{"error": mensaje})
}

func (m *mesa) salud(w http.ResponseWriter, r *http.Request) {
	responder(w, http.StatusOK, map[string]string{
		"servicio": "mesa-de-ayuda",
		"estado":   "arriba",
		"modo":     etiquetaModo(),
		// arranque sirve para notar un reinicio del proceso: si cambia, el
		// servicio se cayo y volvio.
		"arranque": arranque.Format(time.RFC3339),
	})
}

var arranque = time.Now().UTC()

// ============================================================================
//  CWE-532 · Datos sensibles en la bitacora
// ============================================================================

// trazar registra cada peticion.
//
// MODO=inseguro: escribe el cuerpo COMPLETO y la cookie de sesion. En
// /api/sesion el cuerpo trae la contrasena y la CURP; en el resto, la cookie
// es un credencial valido. Cualquiera que lea la bitacora (operaciones, un
// agregador de registros, un respaldo) se queda con sesiones utilizables.
//
// MODO=seguro: solo metadatos. Nada de cuerpo, y la cookie se reduce a sus
// primeros 6 caracteres para poder correlacionar sin poder reutilizarla.
func (m *mesa) trazar(siguiente http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		inicio := time.Now()
		cookie := ""
		if c, err := r.Cookie("sesion"); err == nil {
			cookie = c.Value
		}

		if inseguro {
			var cuerpo []byte
			if r.Body != nil {
				cuerpo, _ = io.ReadAll(io.LimitReader(r.Body, 8192))
				r.Body = io.NopCloser(strings.NewReader(string(cuerpo)))
			}
			log.Printf("peticion metodo=%s ruta=%s consulta=%q sesion=%s cuerpo=%s",
				r.Method, r.URL.Path, r.URL.RawQuery, cookie, string(cuerpo))
		} else {
			log.Printf("peticion metodo=%s ruta=%s bytes=%d sesion=%s",
				r.Method, r.URL.Path, r.ContentLength, prefijo(cookie))
		}

		siguiente.ServeHTTP(w, r)
		log.Printf("respuesta ruta=%s duracion=%s", r.URL.Path, time.Since(inicio))
	})
}

// prefijo deja los primeros 6 caracteres: suficiente para correlacionar dos
// lineas de la bitacora, insuficiente para reutilizar la sesion.
func prefijo(s string) string {
	if s == "" {
		return "(sin sesion)"
	}
	if len(s) <= 6 {
		return "******"
	}
	return s[:6] + "…"
}

// ---- Sesion ----------------------------------------------------------------

func (m *mesa) abrirSesion(w http.ResponseWriter, r *http.Request) {
	var entrada struct {
		Usuario string `json:"usuario"`
		Clave   string `json:"clave"`
		CURP    string `json:"curp"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&entrada); err != nil {
		fallo(w, http.StatusBadRequest, "cuerpo invalido")
		return
	}
	usuario := strings.ToLower(strings.TrimSpace(entrada.Usuario))
	if usuario == "" || len(entrada.Clave) < 8 {
		fallo(w, http.StatusBadRequest, "usuario o clave invalidos")
		return
	}

	valor := aleatorio(24)
	m.mu.Lock()
	m.sesion[valor] = usuario
	tokenCSRF := aleatorio(16)
	m.csrf[usuario] = tokenCSRF
	m.mu.Unlock()

	// CWE-352: en modo inseguro la cookie va con SameSite=None, asi que el
	// navegador la envia tambien en peticiones que nacen en OTRO sitio.
	cookie := &http.Cookie{
		Name:     "sesion",
		Value:    valor,
		Path:     "/",
		HttpOnly: true,
	}
	if inseguro {
		cookie.SameSite = http.SameSiteNoneMode
	} else {
		cookie.SameSite = http.SameSiteLaxMode
	}
	http.SetCookie(w, cookie)

	respuesta := map[string]string{"mensaje": "sesion iniciada", "usuario": usuario}
	if !inseguro {
		respuesta["token_csrf"] = tokenCSRF
	}
	responder(w, http.StatusOK, respuesta)
}

func (m *mesa) usuarioDe(r *http.Request) (string, bool) {
	c, err := r.Cookie("sesion")
	if err != nil {
		return "", false
	}
	m.mu.Lock()
	usuario, ok := m.sesion[c.Value]
	m.mu.Unlock()
	return usuario, ok
}

func aleatorio(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return strings.Repeat("0", n*2)
	}
	return hex.EncodeToString(b)
}

func (m *mesa) listarTickets(w http.ResponseWriter, r *http.Request) {
	if _, ok := m.usuarioDe(r); !ok {
		fallo(w, http.StatusUnauthorized, "falta la sesion")
		return
	}
	m.mu.Lock()
	lista := make([]Ticket, 0, len(m.tickets))
	for _, t := range m.tickets {
		lista = append(lista, *t)
	}
	m.mu.Unlock()
	responder(w, http.StatusOK, map[string]any{"total": len(lista), "tickets": lista})
}

// ============================================================================
//  CWE-352 · Falsificacion de peticion en sitios cruzados (repaso de 4.1)
// ============================================================================

// cerrarTicket cambia el estado: es una accion con efecto.
//
// MODO=inseguro: basta la cookie de sesion. Un formulario alojado en otro
// dominio puede enviarla (SameSite=None) y el servidor no distingue si la
// peticion la quiso el usuario o la escribio un tercero.
//
// MODO=seguro: doble envio. El token anti-CSRF debe venir en la cabecera
// X-Token-CSRF y coincidir con el de la sesion. Un formulario cruzado puede
// mandar la cookie, pero NO puede poner cabeceras propias ni leer el token.
func (m *mesa) cerrarTicket(w http.ResponseWriter, r *http.Request) {
	usuario, ok := m.usuarioDe(r)
	if !ok {
		fallo(w, http.StatusUnauthorized, "falta la sesion")
		return
	}

	if !inseguro {
		m.mu.Lock()
		esperado := m.csrf[usuario]
		m.mu.Unlock()
		recibido := r.Header.Get("X-Token-CSRF")
		if esperado == "" || subtle.ConstantTimeCompare([]byte(recibido), []byte(esperado)) != 1 {
			fallo(w, http.StatusForbidden, "token anti-CSRF ausente o invalido")
			return
		}
	}

	id, err := strconv.Atoi(r.PathValue("id"))
	if err != nil || id <= 0 {
		fallo(w, http.StatusBadRequest, "identificador invalido")
		return
	}

	m.mu.Lock()
	t, existe := m.tickets[id]
	if existe {
		t.Estado = "cerrado"
		t.Atendido = usuario
	}
	m.mu.Unlock()

	if !existe {
		fallo(w, http.StatusNotFound, "ticket no encontrado")
		return
	}
	responder(w, http.StatusOK, map[string]any{"mensaje": "ticket cerrado", "ticket": t})
}

// ============================================================================
//  CWE-754 y CWE-248 · Condicion excepcional sin comprobar y panico que mata
// ============================================================================

// notificar manda avisos por los canales que pide el cliente.
//
// MODO=inseguro: NO comprueba que la lista venga con elementos (CWE-754) y
// hace el trabajo en una goroutine (CWE-248). Un panico dentro de una
// goroutine NO lo recupera net/http: tumba el PROCESO COMPLETO. El contenedor
// se reinicia y se pierde todo el estado en memoria (sesiones y tickets).
//
// MODO=seguro: valida la lista antes (CWE-754) y la goroutine lleva su propio
// recover (CWE-248), asi que un fallo inesperado degrada una notificacion, no
// el servicio.
func (m *mesa) notificar(w http.ResponseWriter, r *http.Request) {
	if _, ok := m.usuarioDe(r); !ok {
		fallo(w, http.StatusUnauthorized, "falta la sesion")
		return
	}
	id, err := strconv.Atoi(r.PathValue("id"))
	if err != nil || id <= 0 {
		fallo(w, http.StatusBadRequest, "identificador invalido")
		return
	}

	var entrada struct {
		Canales []string `json:"canales"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&entrada); err != nil {
		fallo(w, http.StatusBadRequest, "cuerpo invalido")
		return
	}

	if !inseguro {
		// CWE-754: la condicion excepcional se comprueba ANTES.
		if len(entrada.Canales) == 0 {
			fallo(w, http.StatusBadRequest, "hay que indicar al menos un canal")
			return
		}
		for _, c := range entrada.Canales {
			if c != "correo" && c != "sms" {
				fallo(w, http.StatusBadRequest, "canal no soportado: "+c)
				return
			}
		}
		go func(canales []string) {
			// CWE-248: la goroutine se protege sola.
			defer func() {
				if r := recover(); r != nil {
					log.Printf("evento=notificacion_fallida detalle=%v", r)
				}
			}()
			for _, c := range canales {
				log.Printf("evento=notificacion_enviada canal=%s ticket=%d", c, id)
			}
		}(entrada.Canales)
		responder(w, http.StatusAccepted, map[string]any{
			"mensaje": "notificacion encolada", "canales": len(entrada.Canales),
		})
		return
	}

	// Modo inseguro: ni comprobacion ni recover.
	go func() {
		principal := entrada.Canales[0]
		log.Printf("evento=notificacion_enviada canal=%s ticket=%d", principal, id)
	}()
	responder(w, http.StatusAccepted, map[string]any{"mensaje": "notificacion encolada"})
}

// ============================================================================
//  CWE-79 · XSS reflejado (repaso de 4.1)
// ============================================================================

var plantillaPanel = htmlplantilla.Must(htmlplantilla.New("panel").Parse(
	`<!DOCTYPE html>
<html lang="es"><head><meta charset="utf-8"><title>Mesa de ayuda</title></head>
<body>
<h1>Panel de la mesa de ayuda</h1>
<p>Aviso: {{.Mensaje}}</p>
<p>Modo: {{.Modo}}</p>
</body></html>
`))

// panel pinta un aviso que llega por la cadena de consulta.
//
// MODO=inseguro: fmt.Fprintf pega el texto dentro del HTML sin neutralizar.
// El navegador no distingue el texto del autor del texto del visitante: si
// llega una etiqueta, la ejecuta.
//
// MODO=seguro: html/template escapa segun el CONTEXTO (HTML, atributo, JS).
// No es un reemplazo de caracteres a mano: entiende donde se esta insertando.
func (m *mesa) panel(w http.ResponseWriter, r *http.Request) {
	mensaje := r.URL.Query().Get("mensaje")
	if mensaje == "" {
		mensaje = "sin avisos"
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")

	if inseguro {
		fmt.Fprintf(w, `<!DOCTYPE html>
<html lang="es"><head><meta charset="utf-8"><title>Mesa de ayuda</title></head>
<body>
<h1>Panel de la mesa de ayuda</h1>
<p>Aviso: %s</p>
<p>Modo: inseguro</p>
</body></html>
`, mensaje)
		return
	}

	_ = plantillaPanel.Execute(w, struct {
		Mensaje string
		Modo    string
	}{Mensaje: mensaje, Modo: "seguro"})
}

// escaparManual queda como referencia de lo que html/template hace solo.
// No se usa en el servidor: esta aqui para las pruebas y para la clase.
func escaparManual(s string) string {
	return html.EscapeString(s)
}
