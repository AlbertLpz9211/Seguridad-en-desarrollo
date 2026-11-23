// =============================================================================
//  main.go  ·  API de calificaciones para el laboratorio de S16
//  Seguridad en Desarrollo de Software (DSING007) — Universidad Nueva Galicia
// =============================================================================
//
//  QUE HACE ESTE PROGRAMA
//  ----------------------
//  Es un servidor web pequeno con tres rutas:
//      POST /login           -> recibe usuario y contrasena; si son correctos
//                               devuelve un "token" (un pase firmado, JWT).
//      GET  /calificaciones  -> ruta PROTEGIDA: solo responde si le muestras
//                               el pase en la cabecera
//                               "Authorization: Bearer <token>".
//                               Un alumno ve solo SUS calificaciones; un
//                               docente ve las de todos.
//      GET  /salud           -> dice si el servidor vive y en que modo esta.
//
//  LA LECCION DEL DIA: DOS DEBILIDADES (CWE)
//  -----------------------------------------
//  CWE-307  (sin limite de intentos de login)
//           En MODO=inseguro, /login deja probar contrasenas SIN LIMITE:
//           un atacante prueba una lista ("diccionario") hasta acertar.
//  CWE-287  (autenticacion impropia)
//           En MODO=inseguro, el codigo que revisa el pase esta hecho "a mano"
//           y tiene tres fallos:
//             (1) acepta pases que dicen "alg":"none" (= "no traigo firma"),
//             (2) no revisa la fecha de caducidad (exp),
//             (3) compara la firma con == (se puede adivinar midiendo tiempos).
//
//  El mismo programa tiene DOS personalidades, elegidas con la variable de
//  entorno MODO:
//      MODO=inseguro  -> las dos debilidades presentes.
//      MODO=seguro    -> limita los intentos (golang.org/x/time/rate) y revisa
//                        el pase con una libreria madura (golang-jwt/jwt/v5).
//  Comparar las dos personalidades es el objetivo pedagogico.
//
//  AVISO ETICO-LEGAL
//  -----------------
//  Es DELIBERADAMENTE VULNERABLE en MODO=inseguro. Ejecutar SOLO en entorno
//  local y aislado (127.0.0.1). Atacar sistemas de terceros es delito federal
//  (Codigo Penal Federal, arts. 211 bis 1 a 211 bis 7).
// =============================================================================

// 'package main' declara que este archivo forma un PROGRAMA EJECUTABLE
// (a diferencia de una libreria, que seria 'package otraCosa').
package main

// 'import' trae herramientas ya hechas. Las primeras son de la biblioteca
// estandar de Go; las ultimas tres son librerias externas (ver go.mod).
import (
	"context"         // para "colgarle" datos a una peticion (quien es el usuario)
	"crypto/hmac"     // para calcular firmas HMAC (las usa el verificador inseguro)
	"crypto/rand"     // numeros aleatorios SEGUROS: para generar el secreto
	"crypto/sha256"   // la funcion hash SHA-256 (HS256 = HMAC + SHA-256)
	"encoding/base64" // un JWT viaja en base64url: texto seguro para URLs
	"encoding/json"   // para leer y escribir datos en formato JSON
	"errors"          // para crear mensajes de error propios
	"log"             // para imprimir mensajes en la consola del servidor
	"net"             // para separar la IP del puerto en la direccion del cliente
	"net/http"        // el corazon: convierte este programa en un servidor web
	"os"              // para leer variables de entorno (MODO, JWT_SECRETO)
	"strings"         // para limpiar y cortar texto
	"sync"            // "candado" (mutex) para que dos peticiones no choquen
	"time"            // para medir tiempos: caducidad del pase, ritmo del limite

	"github.com/golang-jwt/jwt/v5" // libreria madura para crear y revisar JWT
	"golang.org/x/crypto/bcrypt"   // hash lento de contrasenas (visto en S7)
	"golang.org/x/time/rate"       // limitador de ritmo tipo "cubeta de fichas"
)

// 'const' declara valores FIJOS que no cambian mientras corre el programa.
// Todo pase dice QUIEN lo emitio y PARA QUIEN es; el verificador seguro
// rechaza cualquier pase cuyo emisor o destinatario no coincidan.
const (
	emisor    = "api-escuela"        // "iss": quien emite el pase
	audiencia = "api-calificaciones" // "aud": para que API es el pase
	vidaToken = 15 * time.Minute     // el pase sirve 15 minutos y luego caduca
)

// 'usuario' es el MOLDE de una cuenta. Guardamos el HASH de la contrasena,
// nunca la contrasena en claro (si roban la memoria, no la leen).
type usuario struct {
	Nombre string // nombre de acceso, p. ej. "ana"
	Rol    string // "alumno" o "docente"
	Hash   []byte // resultado de bcrypt (bytes, no texto legible)
}

// 'calificacion' es el MOLDE de una nota. Las etiquetas `json:"..."` dicen
// como se llama cada campo cuando viaja por la red en formato JSON.
type calificacion struct {
	Alumno  string  `json:"alumno"`  // a quien pertenece la nota
	Materia string  `json:"materia"` // nombre de la materia
	Nota    float64 `json:"nota"`    // numero con decimales
}

// 'reclamos' (en ingles "claims") es lo que va ESCRITO DENTRO del pase:
// el rol del usuario y los campos estandar de JWT (sub, iss, aud, iat, exp),
// que vienen ya definidos en jwt.RegisteredClaims.
type reclamos struct {
	Rol                  string `json:"rol"` // nuestro campo propio
	jwt.RegisteredClaims        // "incrustado": aporta sub, iss, aud, iat, exp
}

// 'servidor' es una cajita que guarda lo que TODOS los manejadores necesitan.
type servidor struct {
	modo           string             // "inseguro" o "seguro"
	secreto        []byte             // clave para FIRMAR y REVISAR pases
	usuarios       map[string]usuario // "base de datos" en memoria: nombre -> cuenta
	calificaciones []calificacion     // los datos protegidos
	hashFalso      []byte             // hash de relleno para usuarios que no existen
	porUsuario     *limitadorPorClave // limite de intentos POR CUENTA
	porIP          *limitadorPorClave // limite de intentos POR DIRECCION IP
}

// 'claveContexto' es la "etiqueta" con la que colgamos los reclamos del
// usuario en la peticion, para que la ruta protegida los encuentre despues.
type claveContexto struct{}

// main() es la PUERTA DE ENTRADA: lo primero que se ejecuta al arrancar.
func main() {
	// 1) Leemos la variable de entorno MODO, la pasamos a minusculas y le
	//    quitamos espacios. Si no es exactamente "seguro", usamos "inseguro".
	modo := strings.ToLower(strings.TrimSpace(os.Getenv("MODO")))
	if modo != "seguro" {
		modo = "inseguro" // valor por defecto del laboratorio
	}

	// 2) El SECRETO que firma los pases. Lo leemos del entorno (JWT_SECRETO).
	//    Si no viene, inventamos 32 bytes al azar con crypto/rand (el azar
	//    "bueno", impredecible). Consecuencia: al reiniciar, los pases viejos
	//    dejan de servir. En un laboratorio eso esta bien.
	secreto := []byte(os.Getenv("JWT_SECRETO"))
	if len(secreto) == 0 {
		secreto = make([]byte, 32) // una "caja" de 32 bytes vacia
		if _, err := rand.Read(secreto); err != nil {
			log.Fatalf("no se pudo generar el secreto: %v", err) // sin secreto no hay API
		}
	}

	// 3) Creamos el servidor con sus usuarios de ejemplo.
	s := nuevoServidor(modo, secreto)

	// 4) Encendemos el servidor en el puerto 8080. En vez de la forma corta
	//    http.ListenAndServe, armamos un http.Server con TIEMPOS LIMITE: asi
	//    un cliente lento (o malicioso) no retiene conexiones para siempre.
	addr := ":8080"
	log.Printf("API de calificaciones escuchando en %s | MODO=%s", addr, s.modo)
	srv := &http.Server{
		Addr:              addr,             // donde escuchar
		Handler:           s.rutas(),        // quien atiende cada ruta
		ReadHeaderTimeout: 5 * time.Second,  // maximo para recibir las cabeceras
		ReadTimeout:       10 * time.Second, // maximo para recibir toda la peticion
		WriteTimeout:      10 * time.Second, // maximo para enviar la respuesta
	}
	log.Fatal(srv.ListenAndServe()) // si falla, log.Fatal detiene todo
}

// nuevoServidor arma el servidor con sus datos de ejemplo. Esta SEPARADO de
// main() para que las pruebas (main_test.go) puedan crear uno sin abrir puertos.
func nuevoServidor(modo string, secreto []byte) *servidor {
	// Tres cuentas sembradas. Bruno tiene una contrasena DEBIL que aparece en
	// cualquier diccionario: es la que encontrara la fuerza bruta.
	semillas := []struct{ nombre, rol, contrasena string }{
		{"ana", "alumno", "Ana#Segura-2026!"},
		{"bruno", "alumno", "qwerty123"},
		{"docente", "docente", "Doc!Calif-7f3a9c-2026"},
	}
	usuarios := make(map[string]usuario) // mapa vacio: nombre -> cuenta
	for _, u := range semillas {         // recorremos cada semilla
		// bcrypt calcula el hash con "sal" (azar) y un costo (lentitud a
		// proposito). Guardamos SOLO el hash.
		h, err := bcrypt.GenerateFromPassword([]byte(u.contrasena), bcrypt.DefaultCost)
		if err != nil {
			log.Fatalf("bcrypt: %v", err)
		}
		usuarios[u.nombre] = usuario{Nombre: u.nombre, Rol: u.rol, Hash: h}
	}

	// Hash de RELLENO: si alguien prueba un usuario que NO existe, comparamos
	// igual contra este hash. Asi la respuesta tarda lo mismo exista o no la
	// cuenta, y el atacante no puede averiguar por el tiempo que nombres son
	// reales.
	falso, _ := bcrypt.GenerateFromPassword([]byte("relleno-no-es-una-contrasena"), bcrypt.DefaultCost)

	// Devolvemos la "cajita" servidor ya llena.
	return &servidor{
		modo:      modo,
		secreto:   secreto,
		usuarios:  usuarios,
		hashFalso: falso,
		calificaciones: []calificacion{ // las cuatro notas del ejemplo
			{"ana", "Seguridad en Desarrollo de Software", 9.5},
			{"ana", "Desarrollo Web Back-End", 9.1},
			{"bruno", "Seguridad en Desarrollo de Software", 6.8},
			{"bruno", "Desarrollo Web Back-End", 7.4},
		},
		// POR CUENTA: 5 intentos seguidos; despues, 1 ficha nueva cada 12 s
		// (o sea, 5 intentos por minuto como maximo).
		porUsuario: nuevoLimitador(rate.Every(12*time.Second), 5),
		// POR IP: 20 intentos seguidos; despues, 1 cada 3 s. Frena a quien
		// prueba la MISMA contrasena con MUCHOS usuarios ("password spraying").
		porIP: nuevoLimitador(rate.Every(3*time.Second), 20),
	}
}

// rutas arma el ENRUTADOR: decide que funcion atiende cada ruta y metodo.
func (s *servidor) rutas() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /login", s.login) // pedir pase
	// /calificaciones pasa PRIMERO por el "guardia" autenticar; solo si el
	// guardia aprueba el pase, llega a verCalificaciones.
	mux.Handle("GET /calificaciones", s.autenticar(http.HandlerFunc(s.verCalificaciones)))
	// Ruta de "salud": util para saber si el servidor vive y en que modo esta.
	mux.HandleFunc("GET /salud", func(w http.ResponseWriter, r *http.Request) {
		escribirJSON(w, http.StatusOK, map[string]string{"estado": "ok", "modo": s.modo})
	})
	return mux
}

// -----------------------------------------------------------------------------
//  POST /login  ·  aqui vive CWE-307
// -----------------------------------------------------------------------------

// login atiende  POST /login  con un cuerpo JSON {"usuario":..., "contrasena":...}.
func (s *servidor) login(w http.ResponseWriter, r *http.Request) {
	// Ponemos TECHO al tamano del cuerpo: nadie necesita mas de 4 KiB para
	// mandar usuario y contrasena. Evita que nos manden megas de basura.
	r.Body = http.MaxBytesReader(w, r.Body, 4096)

	// Molde "de un solo uso" para lo que llega en el cuerpo.
	var c struct {
		Usuario    string `json:"usuario"`
		Contrasena string `json:"contrasena"`
	}
	// Convertimos el JSON recibido al molde. Si no es JSON valido -> 400.
	if err := json.NewDecoder(r.Body).Decode(&c); err != nil {
		escribirJSON(w, http.StatusBadRequest, map[string]string{"error": "json invalido"})
		return
	}
	// Normalizamos el nombre: minusculas y sin espacios ("Bruno " = "bruno").
	nombre := strings.ToLower(strings.TrimSpace(c.Usuario))

	if s.modo == "seguro" {
		// ================== VERSION SEGURA (mitiga CWE-307) ==================
		// ANTES de mirar la contrasena, preguntamos a DOS limitadores si este
		// intento esta permitido: uno por IP y otro por cuenta. Si cualquiera
		// dice que no, respondemos 429 ("Too Many Requests") SIN revisar la
		// contrasena. Ni siquiera la correcta pasa mientras dure la espera.
		if !s.porIP.permitir(ipCliente(r)) || !s.porUsuario.permitir(nombre) {
			// Retry-After le dice al cliente LEGITIMO cuantos segundos esperar.
			w.Header().Set("Retry-After", "12")
			// Dejamos rastro en la bitacora (A09). Jamas la contrasena.
			log.Printf("login limitado: usuario=%q ip=%s", nombre, ipCliente(r))
			escribirJSON(w, http.StatusTooManyRequests, map[string]string{"error": "demasiados intentos, espera e intenta de nuevo"})
			return
		}
	}
	// ================== VERSION INSEGURA (CWE-307) ==================
	// En MODO=inseguro no hay NADA antes de esta linea: cada peticion llega
	// directo a comparar la contrasena, sin limite de intentos ni de ritmo.
	// ESTO ES UN ANTIPATRON mostrado a proposito.

	// Buscamos la cuenta. 'existe' vale true o false.
	u, existe := s.usuarios[nombre]
	hash := s.hashFalso // por defecto, el hash de relleno...
	if existe {
		hash = u.Hash // ...y si la cuenta existe, el suyo de verdad
	}
	// bcrypt compara la contrasena recibida contra el hash. Tarda ~0.1 s A
	// PROPOSITO (eso protege si roban la base), pero NO limita cuantas veces
	// se puede intentar: esa es la leccion de CWE-307.
	errClave := bcrypt.CompareHashAndPassword(hash, []byte(c.Contrasena))
	if !existe || errClave != nil {
		// MISMO mensaje para "no existe" y "contrasena mala": no damos pistas.
		escribirJSON(w, http.StatusUnauthorized, map[string]string{"error": "credenciales invalidas"})
		return
	}

	// Credenciales correctas: fabricamos el pase. (Igual en ambos modos: el
	// fallo de CWE-287 no esta en como se FABRICA el pase, sino en como se
	// REVISA.)
	token, err := s.emitirToken(u)
	if err != nil {
		escribirJSON(w, http.StatusInternalServerError, map[string]string{"error": "no se pudo emitir el token"})
		return
	}
	// 200 = OK. Devolvemos el pase y cuantos segundos dura.
	escribirJSON(w, http.StatusOK, map[string]any{"token": token, "expira_en_segundos": int(vidaToken.Seconds())})
}

// emitirToken fabrica un JWT firmado con HMAC-SHA256 (el "HS256" de JWT).
func (s *servidor) emitirToken(u usuario) (string, error) {
	ahora := time.Now()
	rc := reclamos{
		Rol: u.Rol, // lo que la ruta protegida usara para decidir que mostrar
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   u.Nombre,                                 // "sub": a quien pertenece
			Issuer:    emisor,                                   // "iss": quien lo emite
			Audience:  jwt.ClaimStrings{audiencia},              // "aud": para quien es
			IssuedAt:  jwt.NewNumericDate(ahora),                // "iat": cuando se emitio
			ExpiresAt: jwt.NewNumericDate(ahora.Add(vidaToken)), // "exp": cuando caduca
		},
	}
	// NewWithClaims arma la cabecera {"alg":"HS256","typ":"JWT"} + los reclamos.
	// SignedString calcula la FIRMA con nuestro secreto y une las tres partes:
	//      cabecera.reclamos.firma
	return jwt.NewWithClaims(jwt.SigningMethodHS256, rc).SignedString(s.secreto)
}

// -----------------------------------------------------------------------------
//  El "guardia" de las rutas protegidas  ·  aqui vive CWE-287
// -----------------------------------------------------------------------------

// autenticar es un MIDDLEWARE: una funcion que se pone DELANTE de otra.
// Revisa el pase; si es valido deja pasar a 'siguiente', si no responde 401.
func (s *servidor) autenticar(siguiente http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// La cabecera debe ser EXACTAMENTE "Authorization: Bearer <token>".
		// CutPrefix quita "Bearer " del inicio y nos dice si estaba (ok).
		token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || token == "" {
			escribirJSON(w, http.StatusUnauthorized, map[string]string{"error": "falta el token"})
			return
		}

		// Elegimos el revisor segun el modo.
		var rc *reclamos
		var err error
		if s.modo == "seguro" {
			rc, err = s.verificarTokenSeguro(token)
		} else {
			rc, err = s.verificarTokenInseguro(token)
		}
		if err != nil {
			// Al cliente, un mensaje GENERICO; el detalle, solo a la bitacora
			// del servidor (no le explicamos al atacante por que fallo).
			log.Printf("token rechazado: %v", err)
			escribirJSON(w, http.StatusUnauthorized, map[string]string{"error": "token invalido"})
			return
		}
		// Pase aprobado: colgamos los reclamos en la peticion y seguimos.
		ctx := context.WithValue(r.Context(), claveContexto{}, rc)
		siguiente.ServeHTTP(w, r.WithContext(ctx))
	})
}

// ================== VERSION INSEGURA (CWE-287) ==================
// verificarTokenInseguro es un revisor "hecho en casa". Parece razonable,
// pero tiene TRES fallos que aparecen en codigo real.
// ESTO ES UN ANTIPATRON mostrado a proposito.
func (s *servidor) verificarTokenInseguro(token string) (*reclamos, error) {
	// Un JWT son tres pedazos separados por puntos:  cabecera.reclamos.firma
	partes := strings.Split(token, ".")
	if len(partes) != 3 {
		return nil, errors.New("formato invalido")
	}
	// Decodificamos la cabecera (pedazo 0) de base64url a texto JSON.
	cabeceraJSON, err := base64.RawURLEncoding.DecodeString(partes[0])
	if err != nil {
		return nil, err
	}
	// Leemos de la cabecera SOLO el campo "alg" (el algoritmo de firma).
	var cabecera struct {
		Alg string `json:"alg"`
	}
	if err := json.Unmarshal(cabeceraJSON, &cabecera); err != nil {
		return nil, err
	}

	// FALLO 1: quien decide como se revisa la firma es EL PROPIO PASE (o sea,
	// quien lo trae, que puede ser el atacante). "alg":"none" significa
	// "este pase no trae firma" y aqui se ACEPTA (alguien lo dejo "para
	// depurar" y se le olvido quitarlo).
	switch cabecera.Alg {
	case "none":
		// <-- aqui se salta la revision de firma por completo
	case "HS256":
		// Recalculamos la firma que DEBERIA tener el pase...
		firmaEsperada := firmar(s.secreto, partes[0]+"."+partes[1])
		// FALLO 3: ...y la comparamos con ==. Esa comparacion se detiene en
		// el PRIMER caracter distinto, asi que tarda un poquito mas cuantos
		// mas caracteres acierta el atacante: midiendo tiempos se puede ir
		// adivinando la firma. Lo correcto es hmac.Equal (tiempo constante).
		if partes[2] != firmaEsperada {
			return nil, errors.New("firma invalida")
		}
	default:
		return nil, errors.New("algoritmo no soportado")
	}

	// Decodificamos los reclamos (pedazo 1) y los pasamos al molde.
	reclamosJSON, err := base64.RawURLEncoding.DecodeString(partes[1])
	if err != nil {
		return nil, err
	}
	var rc reclamos
	if err := json.Unmarshal(reclamosJSON, &rc); err != nil {
		return nil, err
	}
	// FALLO 2: aqui DEBERIA revisarse rc.ExpiresAt (caducidad), el emisor y
	// el destinatario. No se revisa nada: un pase robado hace un ano sigue
	// sirviendo hoy.
	return &rc, nil
}

// firmar calcula HMAC-SHA256 de 'datos' con 'secreto' y lo pasa a base64url.
// (Solo lo usa el revisor inseguro; el seguro deja esto a la libreria.)
func firmar(secreto []byte, datos string) string {
	m := hmac.New(sha256.New, secreto) // "maquina de firmar" con nuestro secreto
	m.Write([]byte(datos))             // le damos los datos
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

// ================== VERSION SEGURA (mitiga CWE-287) ==================
// verificarTokenSeguro delega en golang-jwt y le dice EXACTAMENTE que aceptar.
// Regla de oro: el SERVIDOR decide las reglas, no el pase.
func (s *servidor) verificarTokenSeguro(token string) (*reclamos, error) {
	rc := &reclamos{} // molde vacio que la libreria llenara
	_, err := jwt.ParseWithClaims(token, rc,
		// keyfunc: "con que clave reviso la firma?" -> con nuestro secreto.
		func(t *jwt.Token) (any, error) { return s.secreto, nil },
		// LISTA DE PERMITIDOS de algoritmos: SOLO HS256. "none" (o cualquier
		// otro) se rechaza aunque el pase lo pida.          -> corrige FALLO 1
		jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Alg()}),
		// El pase DEBE traer "exp"; si ya paso esa fecha, se rechaza.
		//                                                    -> corrige FALLO 2
		jwt.WithExpirationRequired(),
		jwt.WithIssuer(emisor),         // el emisor debe ser el nuestro
		jwt.WithAudience(audiencia),    // y el pase debe ser para ESTA API
		jwt.WithLeeway(30*time.Second), // tolerancia por relojes desfasados
	)
	// Por dentro, la libreria compara la firma con hmac.Equal, que tarda
	// siempre lo mismo.                                       -> corrige FALLO 3
	if err != nil {
		return nil, err
	}
	return rc, nil
}

// -----------------------------------------------------------------------------
//  GET /calificaciones  ·  la ruta protegida
// -----------------------------------------------------------------------------

// verCalificaciones solo se ejecuta si el guardia aprobo el pase.
func (s *servidor) verCalificaciones(w http.ResponseWriter, r *http.Request) {
	// Recuperamos los reclamos que el guardia colgo en la peticion.
	rc := r.Context().Value(claveContexto{}).(*reclamos)
	resultado := []calificacion{} // lista vacia que iremos llenando
	for _, c := range s.calificaciones {
		// El docente ve TODO; un alumno solo las notas a su nombre (sub).
		// OJO: esta regla CONFIA en lo que dice el pase. Si el pase es falso
		// (CWE-287), la regla se cumple "correctamente" con datos falsos.
		if rc.Rol == "docente" || c.Alumno == rc.Subject {
			resultado = append(resultado, c)
		}
	}
	escribirJSON(w, http.StatusOK, map[string]any{
		"usuario":        rc.Subject,
		"rol":            rc.Rol,
		"calificaciones": resultado,
	})
}

// -----------------------------------------------------------------------------
//  El limitador de intentos (la "cubeta de fichas")
// -----------------------------------------------------------------------------

// limitadorPorClave guarda UNA cubeta por cada clave (una por IP, o una por
// cuenta). Cada intento GASTA una ficha; las fichas se REPONEN a ritmo fijo.
// Cubeta vacia -> el intento se rechaza (429).
type limitadorPorClave struct {
	mu      sync.Mutex               // candado: muchas peticiones llegan a la vez
	cubetas map[string]*rate.Limiter // clave -> su cubeta
	ritmo   rate.Limit               // cada cuanto se repone una ficha
	rafaga  int                      // cuantas fichas caben (intentos seguidos)
}

// nuevoLimitador crea un limitador vacio con su ritmo y su rafaga.
func nuevoLimitador(ritmo rate.Limit, rafaga int) *limitadorPorClave {
	return &limitadorPorClave{cubetas: make(map[string]*rate.Limiter), ritmo: ritmo, rafaga: rafaga}
}

// permitir devuelve true si la clave aun tiene ficha (y la gasta).
func (l *limitadorPorClave) permitir(clave string) bool {
	l.mu.Lock()         // cerramos el candado...
	defer l.mu.Unlock() // ...y lo abrimos al salir de la funcion
	c, ok := l.cubetas[clave]
	if !ok { // primera vez que vemos esta clave:
		c = rate.NewLimiter(l.ritmo, l.rafaga) // cubeta nueva, LLENA
		l.cubetas[clave] = c
	}
	return c.Allow() // Allow: "hay ficha?" -> si hay, la gasta y dice true
}

// ipCliente obtiene la IP de la CONEXION (RemoteAddr = "ip:puerto").
// NO usamos la cabecera X-Forwarded-For: esa la escribe el cliente, y un
// atacante pondria una IP distinta en cada intento para saltarse el limite.
// Solo se confia en ella cuando hay un proxy PROPIO delante.
func ipCliente(r *http.Request) string {
	ip, _, err := net.SplitHostPort(r.RemoteAddr) // separa "ip" de "puerto"
	if err != nil {
		return r.RemoteAddr
	}
	return ip
}

// escribirJSON es un AYUDANTE: pone la cabecera correcta, el codigo de estado
// y convierte 'v' (lo que sea) a JSON. Lo usan todos los manejadores.
func escribirJSON(w http.ResponseWriter, codigo int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(codigo)
	_ = json.NewEncoder(w).Encode(v) // '_' descarta el error (respuesta ya enviada)
}
