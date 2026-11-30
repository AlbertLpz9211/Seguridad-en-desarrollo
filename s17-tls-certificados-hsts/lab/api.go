// =============================================================================
//  api.go  ·  La API (papel "lab api")  ·  aqui vive el lado servidor de CWE-319
// =============================================================================
//
//  La API escucha en DOS puertos:
//      :8080  HTTP  (texto claro, sin cifrar)
//      :8443  HTTPS (TLS: cifrado + credencial del servidor)
//
//  MODO=inseguro -> el login funciona IGUAL por los dos puertos. Si el cliente
//                   usa http://, la contrasena viaja en claro (CWE-319).
//  MODO=seguro   -> el puerto 8080 ya no atiende el login: solo REDIRIGE a
//                   https:// (codigo 308). Y las respuestas HTTPS llevan la
//                   cabecera HSTS, que le dice al navegador "a partir de hoy,
//                   conmigo SOLO por HTTPS".
// =============================================================================

package main

import (
	"crypto/rand"   // para fabricar el token de sesion al azar
	"crypto/subtle" // comparacion de tiempo constante
	"crypto/tls"    // la configuracion de TLS del servidor
	"encoding/hex"  // para escribir el token como texto hexadecimal
	"encoding/json" // leer y escribir JSON
	"log"           // bitacora
	"net"           // para separar host y puerto
	"net/http"      // el servidor web
	"path/filepath" // rutas de archivos
	"time"          // tiempos limite
)

// Unica cuenta del laboratorio. (La leccion de hoy no es el hash de
// contrasenas, eso fue S7; aqui importa por DONDE viaja la contrasena.)
const (
	usuarioLab    = "ana"
	contrasenaLab = "Ana#Segura-2026!"
)

// ejecutarAPI enciende los dos puertos.
func ejecutarAPI(modo, dir string) error {
	// Cargamos la credencial LEGITIMA de la API (certificado + llave privada).
	cert, err := tls.LoadX509KeyPair(filepath.Join(dir, "api.pem"), filepath.Join(dir, "api-key.pem"))
	if err != nil {
		return err
	}

	// ---- Puerto 8443: HTTPS (en ambos modos) --------------------------------
	https := &http.Server{
		Addr:              ":8443",
		Handler:           rutasAPI(modo),          // las rutas (con HSTS si es seguro)
		TLSConfig:         configTLSServidor(cert), // version minima, credencial
		ReadHeaderTimeout: 5 * time.Second,
	}

	// ---- Puerto 8080: HTTP ---------------------------------------------------
	var manejadorHTTP http.Handler
	if modo == "seguro" {
		// ================== VERSION SEGURA (mitiga CWE-319) ==================
		// Por HTTP ya no se atiende nada: todo se redirige a HTTPS.
		manejadorHTTP = http.HandlerFunc(redirigirAHTTPS)
	} else {
		// ================== VERSION INSEGURA (CWE-319) ==================
		// El MISMO login, servido tambien por HTTP en texto claro.
		manejadorHTTP = rutasAPI(modo)
	}
	plano := &http.Server{Addr: ":8080", Handler: manejadorHTTP, ReadHeaderTimeout: 5 * time.Second}

	log.Printf("API escuchando en :8080 (HTTP) y :8443 (HTTPS) | MODO=%s", modo)
	go func() { log.Fatal(plano.ListenAndServe()) }() // HTTP en segundo plano
	return https.ListenAndServeTLS("", "")            // HTTPS en primer plano
}

// configTLSServidor: reglas de TLS del servidor.
func configTLSServidor(cert tls.Certificate) *tls.Config {
	return &tls.Config{
		Certificates: []tls.Certificate{cert}, // la credencial que presentamos
		// Version minima TLS 1.2: TLS 1.0 y 1.1 estan obsoletos (RFC 8996) y
		// se rechazan. TLS 1.3 se negocia solo si el cliente lo soporta.
		MinVersion: tls.VersionTLS12,
	}
}

// rutasAPI arma el enrutador de la API.
func rutasAPI(modo string) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /login", login)
	mux.HandleFunc("GET /salud", func(w http.ResponseWriter, r *http.Request) {
		escribirJSON(w, http.StatusOK, map[string]string{"estado": "ok", "modo": modo})
	})
	if modo == "seguro" {
		return conHSTS(mux) // en seguro, toda respuesta lleva HSTS
	}
	return mux
}

// conHSTS envuelve un manejador para agregar la cabecera HSTS.
// ================== VERSION SEGURA (mitiga CWE-319) ==================
func conHSTS(siguiente http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Strict-Transport-Security: "navegador, durante 2 anos (63072000 s)
		// habla conmigo y con mis subdominios SOLO por HTTPS; si alguien te
		// manda a http://, cambialo tu mismo a https:// antes de salir".
		// Solo cuenta si llega por HTTPS (por HTTP el navegador la ignora).
		w.Header().Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
		siguiente.ServeHTTP(w, r)
	})
}

// redirigirAHTTPS contesta 308 ("vete a esta otra direccion, con el mismo
// metodo y cuerpo") apuntando a la version https:// de lo que se pidio.
func redirigirAHTTPS(w http.ResponseWriter, r *http.Request) {
	host, _, err := net.SplitHostPort(r.Host) // "api:8080" -> "api"
	if err != nil {
		host = r.Host
	}
	// OJO: si esto era un POST /login, el cuerpo (con la contrasena) YA viajo
	// en claro hasta aqui. La redireccion protege las SIGUIENTES peticiones,
	// no la primera. Por eso el cliente debe usar https:// desde el inicio, y
	// por eso existe HSTS.
	log.Printf("peticion por HTTP recibida (%s %s): redirigida a HTTPS", r.Method, r.URL.Path)
	http.Redirect(w, r, "https://"+host+":8443"+r.URL.RequestURI(), http.StatusPermanentRedirect)
}

// login revisa usuario y contrasena; si son correctos devuelve un token.
func login(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 4096) // techo de 4 KiB al cuerpo
	var c struct {
		Usuario    string `json:"usuario"`
		Contrasena string `json:"contrasena"`
	}
	if err := json.NewDecoder(r.Body).Decode(&c); err != nil {
		escribirJSON(w, http.StatusBadRequest, map[string]string{"error": "json invalido"})
		return
	}
	// ConstantTimeCompare tarda lo mismo acierte o no (no filtra por tiempo).
	okU := subtle.ConstantTimeCompare([]byte(c.Usuario), []byte(usuarioLab))
	okC := subtle.ConstantTimeCompare([]byte(c.Contrasena), []byte(contrasenaLab))
	if okU&okC != 1 {
		escribirJSON(w, http.StatusUnauthorized, map[string]string{"error": "credenciales invalidas"})
		return
	}
	// Token de sesion: 16 bytes al azar escritos en hexadecimal (32 letras).
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	escribirJSON(w, http.StatusOK, map[string]string{"token": hex.EncodeToString(b)})
}

// escribirJSON pone cabecera, codigo de estado y cuerpo JSON.
func escribirJSON(w http.ResponseWriter, codigo int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(codigo)
	_ = json.NewEncoder(w).Encode(v)
}
