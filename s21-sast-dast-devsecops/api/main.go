// ============================================================================
//  main.go  ·  Laboratorio S21: SAST, DAST y DevSecOps
//  Seguridad en Desarrollo de Software (DSING007) — Universidad Nueva Galicia
// ----------------------------------------------------------------------------
//  El "portal de becas": una API con DOS motores intercambiables.
//
//    MODO=inseguro -> paquete inseguro/ : CWE-327, CWE-330, CWE-78
//    MODO=seguro   -> paquete seguro/   : las tres mitigadas
//
//  Este archivo NO contiene criptografía ni llamadas al sistema: solo elige el
//  motor y atiende HTTP. Por eso la tubería de CI puede señalar con precisión
//  el paquete culpable, que es la idea de la sesión.
// ============================================================================

package main

import (
	"crypto/hmac"
	"encoding/json"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"escuela/s21/inseguro"
	"escuela/s21/seguro"
)

// Motor es lo que el servidor necesita saber hacer. Los dos paquetes lo
// cumplen sin declararlo: en Go las interfaces se satisfacen de forma
// implícita.
type Motor interface {
	HashClave(clave, sal string) (string, error)
	NuevaSal() (string, error)
	Sello(datos []byte) (string, string)
	TokenRecuperacion(semilla int64) string
	NombreRespaldo(etiqueta string) (string, string, error)
	Algoritmo() string
	Generador() string
	Nombre() string
}

// Cuenta es un usuario del portal.
type Cuenta struct {
	Usuario string
	Sal     string
	Hash    string
}

type portal struct {
	motor  Motor
	mu     sync.Mutex
	cuenta map[string]Cuenta
}

func main() {
	modo := strings.ToLower(strings.TrimSpace(os.Getenv("MODO")))
	var motor Motor
	switch modo {
	case "", "inseguro":
		motor = inseguro.Motor{}
	case "seguro":
		motor = seguro.Motor{}
	default:
		log.Fatalf("MODO debe ser 'inseguro' o 'seguro', llegó %q", modo)
	}

	p := &portal{motor: motor, cuenta: map[string]Cuenta{}}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /salud", p.salud)
	mux.HandleFunc("POST /api/registro", p.registro)
	mux.HandleFunc("POST /api/sesion", p.sesion)
	mux.HandleFunc("POST /api/recuperacion", p.recuperacion)
	mux.HandleFunc("POST /api/respaldo", p.respaldo)
	mux.HandleFunc("GET /api/sello", p.selloDocumento)

	servidor := &http.Server{
		Addr:              ":8080",
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}
	log.Printf("portal de becas escuchando en :8080 (MODO=%s)", motor.Nombre())
	log.Fatal(servidor.ListenAndServe())
}

// ---- Utilidades de respuesta ------------------------------------------------

func responder(w http.ResponseWriter, codigo int, cuerpo any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(codigo)
	_ = json.NewEncoder(w).Encode(cuerpo)
}

func fallo(w http.ResponseWriter, codigo int, mensaje string) {
	responder(w, codigo, map[string]string{"error": mensaje})
}

func (p *portal) salud(w http.ResponseWriter, r *http.Request) {
	responder(w, http.StatusOK, map[string]string{
		"servicio": "portal-becas",
		"estado":   "arriba",
		"modo":     p.motor.Nombre(),
	})
}

// ---- CWE-327: sello del documento ------------------------------------------

func (p *portal) selloDocumento(w http.ResponseWriter, r *http.Request) {
	texto := r.URL.Query().Get("texto")
	if texto == "" {
		fallo(w, http.StatusBadRequest, "falta el parámetro 'texto'")
		return
	}
	if len(texto) > 4096 {
		fallo(w, http.StatusBadRequest, "texto demasiado largo")
		return
	}
	algoritmo, sello := p.motor.Sello([]byte(texto))
	responder(w, http.StatusOK, map[string]string{
		"algoritmo": algoritmo,
		"sello":     sello,
	})
}

// ---- CWE-330: código de recuperación ---------------------------------------

func (p *portal) recuperacion(w http.ResponseWriter, r *http.Request) {
	var entrada struct {
		Usuario string `json:"usuario"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&entrada); err != nil {
		fallo(w, http.StatusBadRequest, "cuerpo inválido")
		return
	}
	// La semilla del motor inseguro es la hora en segundos. El motor seguro la
	// ignora.
	token := p.motor.TokenRecuperacion(time.Now().Unix())
	if token == "" {
		fallo(w, http.StatusInternalServerError, "no se pudo generar el código")
		return
	}
	// Se responde lo mismo exista o no la cuenta, para no filtrar usuarios.
	responder(w, http.StatusOK, map[string]any{
		"mensaje":   "si la cuenta existe, se envió un código de recuperación",
		"token":     token,
		"longitud":  len(token),
		"generador": p.motor.Generador(),
	})
}

// ---- CWE-78: nombre del respaldo -------------------------------------------

func (p *portal) respaldo(w http.ResponseWriter, r *http.Request) {
	var entrada struct {
		Etiqueta string `json:"etiqueta"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&entrada); err != nil {
		fallo(w, http.StatusBadRequest, "cuerpo inválido")
		return
	}
	nombre, orden, err := p.motor.NombreRespaldo(entrada.Etiqueta)
	if err != nil {
		// En la imagen distroless no hay /bin/sh, así que el motor inseguro
		// falla aquí. Eso es defensa en profundidad, NO la corrección: el
		// defecto sigue siendo cómo se arma el comando.
		responder(w, http.StatusInternalServerError, map[string]string{
			"error":   err.Error(),
			"comando": orden,
			"nota":    "el defecto está en cómo se arma el comando, no en que falle",
		})
		return
	}
	responder(w, http.StatusOK, map[string]string{
		"nombre":  nombre,
		"comando": orden,
	})
}

// ---- Registro y sesión (usan HashClave) ------------------------------------

func (p *portal) registro(w http.ResponseWriter, r *http.Request) {
	usuario, clave, ok := leerCredenciales(w, r)
	if !ok {
		return
	}

	sal, err := p.motor.NuevaSal()
	if err != nil {
		fallo(w, http.StatusInternalServerError, "no se pudo generar la sal")
		return
	}
	hash, err := p.motor.HashClave(clave, sal)
	if err != nil {
		fallo(w, http.StatusInternalServerError, "no se pudo derivar la clave")
		return
	}

	p.mu.Lock()
	_, existe := p.cuenta[usuario]
	if !existe {
		p.cuenta[usuario] = Cuenta{Usuario: usuario, Sal: sal, Hash: hash}
	}
	p.mu.Unlock()

	if existe {
		fallo(w, http.StatusConflict, "la cuenta ya existe")
		return
	}
	responder(w, http.StatusCreated, map[string]string{
		"usuario":   usuario,
		"algoritmo": p.motor.Algoritmo(),
		"hash":      hash,
	})
}

func (p *portal) sesion(w http.ResponseWriter, r *http.Request) {
	usuario, clave, ok := leerCredenciales(w, r)
	if !ok {
		return
	}

	p.mu.Lock()
	cuenta, existe := p.cuenta[usuario]
	p.mu.Unlock()
	if !existe {
		// Se deriva igual contra una cuenta señuelo para no delatar por tiempos
		// si la cuenta existe o no.
		cuenta = Cuenta{Sal: strings.Repeat("0", 32), Hash: strings.Repeat("0", 64)}
	}

	calculado, err := p.motor.HashClave(clave, cuenta.Sal)
	if err != nil || !hmac.Equal([]byte(calculado), []byte(cuenta.Hash)) || !existe {
		fallo(w, http.StatusUnauthorized, "credenciales inválidas")
		return
	}
	responder(w, http.StatusOK, map[string]string{
		"mensaje": "sesión iniciada",
		"usuario": usuario,
	})
}

func leerCredenciales(w http.ResponseWriter, r *http.Request) (string, string, bool) {
	var entrada struct {
		Usuario string `json:"usuario"`
		Clave   string `json:"clave"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&entrada); err != nil {
		fallo(w, http.StatusBadRequest, "cuerpo inválido")
		return "", "", false
	}
	usuario := strings.ToLower(strings.TrimSpace(entrada.Usuario))
	if usuario == "" || len(usuario) > 40 {
		fallo(w, http.StatusBadRequest, "usuario inválido")
		return "", "", false
	}
	if len(entrada.Clave) < 8 || len(entrada.Clave) > 128 {
		fallo(w, http.StatusBadRequest, "la clave debe tener entre 8 y 128 caracteres")
		return "", "", false
	}
	return usuario, entrada.Clave, true
}
