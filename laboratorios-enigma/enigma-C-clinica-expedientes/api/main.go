package main

import (
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

type Usuario struct {
	Usuario    string
	Sal        string
	Hash       string
	Rol        string
	PacienteID int
}

type Expediente struct {
	ID          int      `json:"id"`
	PacienteID  int      `json:"paciente_id"`
	Paciente    string   `json:"paciente"`
	Nacimiento  string   `json:"nacimiento"`
	Sangre      string   `json:"tipo_sangre"`
	Diagnostico string   `json:"diagnostico"`
	Alergias    []string `json:"alergias"`
	Notas       string   `json:"notas"`
}

type Cita struct {
	ID         int    `json:"id"`
	PacienteID int    `json:"paciente_id"`
	Fecha      string `json:"fecha"`
	Area       string `json:"area"`
}

type Sesion struct {
	Usuario    string `json:"usr"`
	Rol        string `json:"rol"`
	PacienteID int    `json:"pid"`
	Expira     int64  `json:"exp"`
}

const iteraciones = 210000

var usuarios = map[string]Usuario{
	"ana.ramirez": {
		Usuario: "ana.ramirez", Rol: "paciente", PacienteID: 1001,
		Sal:  "58d5dd3935f825e7b99016fb495989e6",
		Hash: "1456a041e580e67091e632216853bddf8e700ea00ae350a282c940d6c8c5c712",
	},
	"luis.mendoza": {
		Usuario: "luis.mendoza", Rol: "paciente", PacienteID: 1002,
		Sal:  "92a1b551f2621201dd0bcab014010532",
		Hash: "9fcc6b50863dbe86058bc1cd6bd36765a25c3c2d42fd968b338b1e88780dc0fa",
	},
	"dra.navarro": {
		Usuario: "dra.navarro", Rol: "medico", PacienteID: 0,
		Sal:  "3f8403debec0ff6bdee73b2d70da8a8b",
		Hash: "4f90550d25fffdb6b86a5615cefbd4cbadc1d4a0acb479baf019beda29b0afc1",
	},
	"mesa.control": {
		Usuario: "mesa.control", Rol: "recepcion", PacienteID: 0,
		Sal:  "9663832ef9d2bb44bccd03712a2dcc30",
		Hash: "ec79c3549b4236a291785fba801fa5a440cbab4d214966041cb5f7fea8b4b1f7",
	},
}

var permisos = map[string][]string{
	"paciente":  {"expediente:leer", "cita:leer"},
	"medico":    {"expediente:leer", "expediente:escribir", "cita:leer"},
	"recepcion": {"cita:leer"},
}

var expedientes = []Expediente{
	{ID: 5001, PacienteID: 1001, Paciente: "Ana Ramirez Soto", Nacimiento: "1994-03-12",
		Sangre: "O+", Diagnostico: "Asma leve intermitente",
		Alergias: []string{"polen", "acido acetilsalicilico"},
		Notas:    "Usa inhalador de rescate. Control cada seis meses."},
	{ID: 5002, PacienteID: 1002, Paciente: "Luis Mendoza Prieto", Nacimiento: "1988-07-30",
		Sangre: "A-", Diagnostico: "Hipertension arterial etapa 1",
		Alergias: []string{"penicilina"},
		Notas:    "Dieta baja en sodio. Vigilar apego al tratamiento."},
	{ID: 5003, PacienteID: 1001, Paciente: "Ana Ramirez Soto", Nacimiento: "1994-03-12",
		Sangre: "O+", Diagnostico: "Anemia por deficiencia de hierro",
		Alergias: []string{"polen", "acido acetilsalicilico"},
		Notas:    "Suplemento de hierro por tres meses. Repetir biometria."},
	{ID: 5004, PacienteID: 1003, Paciente: "Carmen Ortiz Lazaro", Nacimiento: "1971-11-05",
		Sangre: "B+", Diagnostico: "Diabetes mellitus tipo 2",
		Alergias: []string{},
		Notas:    "Glucosa en ayunas 148 mg/dL. Derivada a nutricion."},
}

var citas = []Cita{
	{ID: 7001, PacienteID: 1001, Fecha: "2026-12-15", Area: "neumologia"},
	{ID: 7002, PacienteID: 1002, Fecha: "2026-12-16", Area: "cardiologia"},
	{ID: 7003, PacienteID: 1003, Fecha: "2026-12-18", Area: "nutricion"},
}

type clinica struct {
	clave []byte
}

func main() {
	clave := os.Getenv("CLAVE_SESION")
	if clave == "" {
		clave = "clave-de-laboratorio-c-no-usar-fuera"
	}
	c := &clinica{clave: []byte(clave)}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /salud", c.salud)
	mux.HandleFunc("POST /api/sesion", c.abrirSesion)
	mux.HandleFunc("GET /api/perfil", c.conSesion(c.perfil))
	mux.HandleFunc("GET /api/expedientes", c.conSesion(c.listarExpedientes))
	mux.HandleFunc("GET /api/expedientes/{id}", c.conSesion(c.expedientePorID))
	mux.HandleFunc("GET /api/citas", c.conSesion(c.listarCitas))

	servidor := &http.Server{
		Addr:              ":8080",
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}
	log.Println("expedientes de la clinica escuchando en :8080")
	log.Fatal(servidor.ListenAndServe())
}

func responder(w http.ResponseWriter, codigo int, cuerpo any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(codigo)
	_ = json.NewEncoder(w).Encode(cuerpo)
}

func fallo(w http.ResponseWriter, codigo int, mensaje string) {
	responder(w, codigo, map[string]string{"error": mensaje})
}

func (c *clinica) salud(w http.ResponseWriter, r *http.Request) {
	responder(w, http.StatusOK, map[string]string{"servicio": "clinica-expedientes", "estado": "arriba"})
}

func derivar(clave, sal string) (string, error) {
	bytesSal, err := hex.DecodeString(sal)
	if err != nil {
		return "", err
	}
	h, err := pbkdf2.Key(sha256.New, clave, bytesSal, iteraciones, 32)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(h), nil
}

func (c *clinica) firmar(s Sesion) (string, error) {
	cuerpo, err := json.Marshal(s)
	if err != nil {
		return "", err
	}
	parte := base64.RawURLEncoding.EncodeToString(cuerpo)
	mac := hmac.New(sha256.New, c.clave)
	mac.Write([]byte(parte))
	firma := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return parte + "." + firma, nil
}

func (c *clinica) verificar(token string) (Sesion, bool) {
	var s Sesion
	partes := strings.Split(token, ".")
	if len(partes) != 2 {
		return s, false
	}
	mac := hmac.New(sha256.New, c.clave)
	mac.Write([]byte(partes[0]))
	esperada := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	if !hmac.Equal([]byte(esperada), []byte(partes[1])) {
		return s, false
	}
	cuerpo, err := base64.RawURLEncoding.DecodeString(partes[0])
	if err != nil {
		return s, false
	}
	if err := json.Unmarshal(cuerpo, &s); err != nil {
		return s, false
	}
	if time.Now().UTC().Unix() >= s.Expira {
		return s, false
	}
	if _, existe := permisos[s.Rol]; !existe {
		return s, false
	}
	return s, true
}

func puede(rol, permiso string) bool {
	for _, p := range permisos[rol] {
		if p == permiso {
			return true
		}
	}
	return false
}

func (c *clinica) abrirSesion(w http.ResponseWriter, r *http.Request) {
	var entrada struct {
		Usuario string `json:"usuario"`
		Clave   string `json:"clave"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&entrada); err != nil {
		fallo(w, http.StatusBadRequest, "cuerpo invalido")
		return
	}

	u, existe := usuarios[strings.ToLower(strings.TrimSpace(entrada.Usuario))]
	if !existe {
		u = Usuario{Sal: "00000000000000000000000000000000", Hash: strings.Repeat("0", 64)}
	}
	calculado, err := derivar(entrada.Clave, u.Sal)
	if err != nil || !hmac.Equal([]byte(calculado), []byte(u.Hash)) || !existe {
		fallo(w, http.StatusUnauthorized, "credenciales invalidas")
		return
	}

	token, err := c.firmar(Sesion{
		Usuario:    u.Usuario,
		Rol:        u.Rol,
		PacienteID: u.PacienteID,
		Expira:     time.Now().UTC().Add(30 * time.Minute).Unix(),
	})
	if err != nil {
		fallo(w, http.StatusInternalServerError, "no se pudo abrir la sesion")
		return
	}
	responder(w, http.StatusOK, map[string]any{
		"token":            token,
		"rol":              u.Rol,
		"vigencia_minutos": 30,
	})
}

type manejadorConSesion func(http.ResponseWriter, *http.Request, Sesion)

func (c *clinica) conSesion(siguiente manejadorConSesion) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		encabezado := r.Header.Get("Authorization")
		if !strings.HasPrefix(encabezado, "Bearer ") {
			fallo(w, http.StatusUnauthorized, "falta el token de sesion")
			return
		}
		s, ok := c.verificar(strings.TrimPrefix(encabezado, "Bearer "))
		if !ok {
			fallo(w, http.StatusUnauthorized, "token invalido o vencido")
			return
		}
		siguiente(w, r, s)
	}
}

func (c *clinica) perfil(w http.ResponseWriter, r *http.Request, s Sesion) {
	responder(w, http.StatusOK, map[string]any{
		"usuario":     s.Usuario,
		"rol":         s.Rol,
		"paciente_id": s.PacienteID,
		"permisos":    permisos[s.Rol],
	})
}

func (c *clinica) listarExpedientes(w http.ResponseWriter, r *http.Request, s Sesion) {
	if !puede(s.Rol, "expediente:leer") {
		fallo(w, http.StatusForbidden, "el rol no tiene permiso para leer expedientes")
		return
	}
	visibles := []Expediente{}
	for _, e := range expedientes {
		if s.Rol == "medico" || e.PacienteID == s.PacienteID {
			visibles = append(visibles, e)
		}
	}
	responder(w, http.StatusOK, map[string]any{"total": len(visibles), "expedientes": visibles})
}

func (c *clinica) expedientePorID(w http.ResponseWriter, r *http.Request, s Sesion) {
	if !puede(s.Rol, "expediente:leer") {
		fallo(w, http.StatusForbidden, "el rol no tiene permiso para leer expedientes")
		return
	}
	id, err := strconv.Atoi(r.PathValue("id"))
	if err != nil || id <= 0 {
		fallo(w, http.StatusBadRequest, "identificador invalido")
		return
	}
	for _, e := range expedientes {
		if e.ID == id {
			responder(w, http.StatusOK, e)
			return
		}
	}
	fallo(w, http.StatusNotFound, "expediente no encontrado")
}

func (c *clinica) listarCitas(w http.ResponseWriter, r *http.Request, s Sesion) {
	if !puede(s.Rol, "cita:leer") {
		fallo(w, http.StatusForbidden, "el rol no tiene permiso para leer citas")
		return
	}
	visibles := []Cita{}
	for _, ct := range citas {
		if s.Rol == "medico" || s.Rol == "recepcion" || ct.PacienteID == s.PacienteID {
			visibles = append(visibles, ct)
		}
	}
	responder(w, http.StatusOK, map[string]any{"total": len(visibles), "citas": visibles})
}
