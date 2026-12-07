// =============================================================================
//  main.go  ·  Laboratorio S18: escaneo de vulnerabilidades (CWE-1395, CWE-16, CWE-209)
//  Seguridad en Desarrollo de Software (DSING007) — Universidad Nueva Galicia
// =============================================================================
//
//  QUE HACE ESTE PROGRAMA
//  ----------------------
//  Es una API pequena de alumnos con DOS personalidades (variable MODO):
//      MODO=inseguro  la API "de fabrica": cabeceras de seguridad ausentes,
//                     errores con todos los detalles internos, un puerto de
//                     depuracion abierto a la red y una dependencia vieja.
//      MODO=seguro    la misma API endurecida.
//
//  Las TRES herramientas de la sesion la escanean desde OTROS contenedores:
//      Nmap     descubre que puertos y servicios estan expuestos   (CWE-16)
//      ZAP      encuentra cabeceras faltantes y errores verbosos   (CWE-16, CWE-209)
//      govulncheck / osv-scanner  encuentran la dependencia vulnerable (CWE-1395)
//
//  CWE DE HOY
//  ----------
//  CWE-1395  Dependency on Vulnerable Third-Party Component
//            gopkg.in/yaml.v2 en la version v2.2.2 (en api/go.mod) tiene
//            vulnerabilidades REALES y publicas; /importar la usa. La version
//            corregida esta en api/deps-seguro/ (no se corrige en este archivo).
//  CWE-16    Configuration
//            Cabeceras de seguridad ausentes, cabecera Server que revela
//            version, y un puerto de depuracion (pprof) abierto a la red.
//  CWE-209   Generation of Error Message Containing Sensitive Information
//            Un id mal escrito devuelve la consulta, la cadena de conexion a la
//            base de datos y la traza de la pila.
//
//  AVISO ETICO-LEGAL
//  -----------------
//  Escanear sistemas ajenos sin autorizacion es delito (Codigo Penal Federal,
//  arts. 211 bis 1 a 211 bis 7). Todo lo de este laboratorio se escanea SOLO
//  dentro de la red privada de Docker o en 127.0.0.1. Uso academico.
// =============================================================================

// 'package main' declara que este archivo forma un PROGRAMA EJECUTABLE.
package main

import (
	"crypto/rand"    // para fabricar el identificador de incidente al azar
	"encoding/hex"   // para escribir ese identificador como texto
	"encoding/json"  // leer y escribir JSON
	"errors"         // para crear y comparar errores
	"io"             // para leer el cuerpo de la peticion
	"log"            // bitacora del servidor
	"net/http"       // el servidor web
	"net/http/pprof" // el panel de depuracion de Go (perfilado en vivo)
	"os"             // para leer variables de entorno
	"runtime/debug"  // para obtener la traza de la pila
	"strconv"        // para convertir texto a numero
	"strings"        // para limpiar texto
	"time"           // tiempos limite del servidor

	"gopkg.in/yaml.v2" // LA DEPENDENCIA DE TERCEROS (CWE-1395): lee YAML
)

// alumno es un registro de la "base de datos" (vive en memoria).
type alumno struct {
	ID       int     `json:"id"`       // numero de lista
	Nombre   string  `json:"nombre"`   // nombre completo
	Promedio float64 `json:"promedio"` // calificacion final
}

// alumnos son los datos de prueba (sinteticos, no son personas reales).
var alumnos = []alumno{
	{ID: 1, Nombre: "Ana Torres", Promedio: 9.4},
	{ID: 2, Nombre: "Bruno Diaz", Promedio: 8.1},
	{ID: 3, Nombre: "Carla Ruiz", Promedio: 7.6},
}

// Cadena de conexion FICTICIA a una base de datos que no existe. Esta en el
// codigo para que se vea lo que un mensaje de error verboso puede regalar.
// En un sistema real vive en un gestor de secretos (S10), nunca en el codigo.
const cadenaConexion = "postgres://app_escuela:Cl4ve-BD-Lab@db-interna:5432/escuela?sslmode=disable"

// maxCuerpo limita el cuerpo de /importar a 64 KiB (en los dos modos).
const maxCuerpo = 64 << 10

// main es la PUERTA DE ENTRADA del programa.
func main() {
	// Leemos MODO del entorno; cualquier valor distinto de "seguro" es inseguro.
	modo := strings.ToLower(strings.TrimSpace(os.Getenv("MODO")))
	if modo != "seguro" {
		modo = "inseguro"
	}
	log.Printf("API S18 iniciando en MODO=%s", modo)

	// ---- Puerto de DEPURACION (pprof) -----------------------------------------
	// Dos servidores en el mismo programa: la API (:8080) y el panel (:9090).
	go func() {
		// Direccion en la que escucha el panel de depuracion (ver direccionPanel).
		direccion := direccionPanel(modo)
		srv := &http.Server{Addr: direccion, Handler: panelDepuracion(), ReadHeaderTimeout: 5 * time.Second}
		log.Printf("panel de depuracion en %s", direccion)
		// ListenAndServe bloquea hasta que el servidor termina; si falla, lo anotamos.
		if err := srv.ListenAndServe(); err != nil {
			log.Printf("panel de depuracion detenido: %v", err)
		}
	}()

	// ---- La API ----------------------------------------------------------------
	api := &http.Server{
		Addr:              ":8080",         // puerto interno del contenedor
		Handler:           rutas(modo),     // las rutas, envueltas en el middleware de cabeceras
		ReadHeaderTimeout: 5 * time.Second, // evita clientes que nunca terminan de enviar cabeceras
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      20 * time.Second,
	}
	// Si ListenAndServe regresa, es porque fallo: log.Fatal imprime y termina.
	log.Fatal(api.ListenAndServe())
}

// direccionPanel decide en QUE interfaz escucha el panel de depuracion.
func direccionPanel(modo string) string {
	if modo == "seguro" {
		// ================== VERSION SEGURA (mitiga CWE-16) ==================
		// Solo el propio contenedor ve este puerto: 127.0.0.1 es "yo mismo".
		return "127.0.0.1:9090"
	}
	// ================== VERSION INSEGURA (CWE-16) ==================
	// ":9090" = TODAS las interfaces: cualquiera en la red lo puede alcanzar.
	return ":9090"
}

// panelDepuracion arma las rutas de pprof (perfilado: pilas, memoria, CPU).
// Es una herramienta LEGITIMA de desarrollo; el error es dejarla a la vista.
func panelDepuracion() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/debug/pprof/", pprof.Index)          // indice del panel
	mux.HandleFunc("/debug/pprof/cmdline", pprof.Cmdline) // linea de comandos del proceso
	mux.HandleFunc("/debug/pprof/profile", pprof.Profile) // perfil de CPU
	mux.HandleFunc("/debug/pprof/symbol", pprof.Symbol)   // simbolos
	mux.HandleFunc("/debug/pprof/trace", pprof.Trace)     // traza de ejecucion
	return mux
}

// rutas construye el enrutador de la API y lo envuelve con las cabeceras.
func rutas(modo string) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", inicio)                     // pagina HTML de bienvenida (ZAP evalua sus cabeceras)                              // el enrutador
	mux.HandleFunc("GET /salud", salud(modo))              // sonda de salud
	mux.HandleFunc("GET /alumnos/{id}", alumnoPorID(modo)) // CWE-209 vive aqui
	mux.HandleFunc("POST /importar", importar(modo))       // CWE-1395 vive aqui
	return cabeceras(modo, mux)                            // CWE-16 (cabeceras) vive aqui
}

// cabeceras es un MIDDLEWARE: una funcion que envuelve a todas las rutas y
// agrega cabeceras HTTP a CADA respuesta.
func cabeceras(modo string, siguiente http.Handler) http.Handler {
	// http.HandlerFunc convierte una funcion comun en un manejador HTTP.
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header() // las cabeceras de la respuesta que vamos a enviar
		if modo == "seguro" {
			// ================== VERSION SEGURA (mitiga CWE-16) ==================
			// Esta API solo devuelve JSON: ningun recurso debe cargarse ni incrustarse.
			h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; form-action 'none'; base-uri 'none'")
			h.Set("X-Content-Type-Options", "nosniff") // el navegador no "adivina" el tipo
			h.Set("X-Frame-Options", "DENY")           // nadie puede meter la API en un <iframe>
			h.Set("Referrer-Policy", "no-referrer")    // no filtra la URL de origen
			h.Set("Cache-Control", "no-store")         // las respuestas no se guardan en cache
			h.Set("Permissions-Policy", "geolocation=(), camera=(), microphone=()")
			h.Set("Cross-Origin-Resource-Policy", "same-origin") // aislamiento (Spectre)
			h.Set("Cross-Origin-Opener-Policy", "same-origin")
			h.Set("Cross-Origin-Embedder-Policy", "require-corp")
		} else {
			// ================== VERSION INSEGURA (CWE-16) ==================
			// Ni una cabecera de proteccion, y ademas la cabecera Server REGALA
			// el nombre y la version del programa y del lenguaje.
			h.Set("Server", "escuela-api/1.4.2 (go1.26; debug=on)")
			h.Set("X-Powered-By", "Go net/http")
		}
		siguiente.ServeHTTP(w, r) // continuamos con la ruta que corresponda
	})
}

// inicio sirve una pagina HTML minima. Una API real suele tener una: documentacion,
// pagina de estado, etc. Importa porque ZAP solo exige CSP y anti-clickjacking
// a las respuestas HTML (a un JSON no se las pide).
func inicio(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = io.WriteString(w, `<!doctype html><html lang="es"><head><meta charset="utf-8"><title>API de alumnos</title></head>`+
		`<body><h1>API de alumnos (laboratorio S18)</h1>`+
		`<p>Prueba <a href="/salud">/salud</a> o <a href="/alumnos/1">/alumnos/1</a>.</p></body></html>`)
}

// salud responde que el servicio esta vivo y en que modo corre.
func salud(modo string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		responderJSON(w, http.StatusOK, map[string]string{"estado": "ok", "modo": modo})
	}
}

// alumnoPorID devuelve un alumno. Aqui vive CWE-209.
func alumnoPorID(modo string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		idTexto := r.PathValue("id")     // el {id} de la URL, como texto
		id, err := strconv.Atoi(idTexto) // lo convertimos a numero; si no es numero, err != nil
		if err != nil {
			// ---- El id no es un numero: aqui se decide cuanto contamos ----
			errorInterno(modo, w, http.StatusBadRequest, err, idTexto)
			return
		}
		for _, a := range alumnos { // buscamos en los datos de prueba
			if a.ID == id {
				responderJSON(w, http.StatusOK, a)
				return
			}
		}
		// No existe: 404 con mensaje corto y generico en los dos modos.
		responderJSON(w, http.StatusNotFound, map[string]string{"error": "alumno no encontrado"})
	}
}

// errorInterno decide que ve el CLIENTE y que queda en la BITACORA.
func errorInterno(modo string, w http.ResponseWriter, estado int, causa error, idTexto string) {
	if modo == "seguro" {
		// ================== VERSION SEGURA (mitiga CWE-209) ==================
		// 1) Un identificador al azar para que soporte pueda ligar queja y bitacora.
		incidente := nuevoIncidente()
		// 2) El detalle TECNICO se queda en la bitacora del servidor (sin la cadena
		//    de conexion ni secretos; evitar secretos en logs es CWE-532, S22).
		log.Printf("incidente=%s id_invalido causa=%v", incidente, causa)
		// 3) El cliente solo recibe un mensaje generico y el identificador.
		responderJSON(w, estado, map[string]string{
			"error":     "solicitud invalida",
			"incidente": incidente,
		})
		return
	}
	// ================== VERSION INSEGURA (CWE-209) ==================
	// Se devuelve TODO al cliente: el texto del error interno, la consulta SQL
	// armada con su entrada, la cadena de conexion con usuario y clave, la ruta
	// del archivo con la linea, y la traza completa de la pila.
	responderJSON(w, http.StatusInternalServerError, map[string]string{
		"error":    "Internal Server Error: " + causa.Error(),
		"consulta": "SELECT id, nombre, promedio FROM alumnos WHERE id = '" + idTexto + "'",
		"conexion": cadenaConexion,
		"archivo":  "/src/main.go",
		"traza":    string(debug.Stack()),
	})
}

// nuevoIncidente fabrica un identificador aleatorio de 8 caracteres hex.
func nuevoIncidente() string {
	b := make([]byte, 4) // 4 bytes = 8 caracteres hexadecimales
	_, _ = rand.Read(b)  // rellena con bytes aleatorios del sistema operativo
	return hex.EncodeToString(b)
}

// errYAML es el error generico que ve el cliente cuando el YAML no sirve.
var errYAML = errors.New("yaml invalido")

// decodificarYAML lee un documento YAML con la biblioteca de terceros.
// ESTA es la llamada que govulncheck encuentra alcanzable desde main().
func decodificarYAML(datos []byte) (map[string]interface{}, error) {
	var doc map[string]interface{} // un mapa generico: expande todos los alias
	if err := yaml.Unmarshal(datos, &doc); err != nil {
		return nil, err
	}
	return doc, nil
}

// importar recibe un documento YAML con calificaciones. Aqui vive CWE-1395.
func importar(modo string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// MaxBytesReader corta cuerpos de mas de 64 KiB (en AMBOS modos).
		cuerpo, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxCuerpo))
		if err != nil {
			responderJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "cuerpo demasiado grande"})
			return
		}
		doc, err := decodificarYAML(cuerpo) // <-- la biblioteca vulnerable (en inseguro)
		if err != nil {
			if modo == "seguro" {
				log.Printf("yaml rechazado: %v", err) // detalle solo en la bitacora
				responderJSON(w, http.StatusBadRequest, map[string]string{"error": errYAML.Error()})
				return
			}
			responderJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		responderJSON(w, http.StatusOK, map[string]int{"claves": len(doc)})
	}
}

// responderJSON escribe una respuesta JSON con el codigo de estado dado.
func responderJSON(w http.ResponseWriter, estado int, cuerpo any) {
	w.Header().Set("Content-Type", "application/json") // le decimos al cliente que es JSON
	w.WriteHeader(estado)                              // codigo HTTP (200, 400, 404...)
	_ = json.NewEncoder(w).Encode(cuerpo)              // convertimos a JSON y lo enviamos
}
