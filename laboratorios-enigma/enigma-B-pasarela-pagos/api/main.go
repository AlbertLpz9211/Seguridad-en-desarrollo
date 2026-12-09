package main

import (
	"bytes"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

type SolicitudCobro struct {
	Titular       string  `json:"titular"`
	NumeroTarjeta string  `json:"numero_tarjeta"`
	MesExpira     int     `json:"mes_expira"`
	AnioExpira    int     `json:"anio_expira"`
	CVV           string  `json:"cvv"`
	Monto         float64 `json:"monto"`
	Concepto      string  `json:"concepto"`
}

type Comprobante struct {
	Folio        string  `json:"folio"`
	Estado       string  `json:"estado"`
	TarjetaFinal string  `json:"tarjeta_final"`
	Monto        float64 `json:"monto"`
	Concepto     string  `json:"concepto"`
	Sello        string  `json:"sello"`
}

type pasarela struct {
	claveComercio []byte
	bitacora      *log.Logger
	mu            sync.Mutex
	comprobantes  []Comprobante
}

func main() {
	clave := os.Getenv("CLAVE_COMERCIO")
	if clave == "" {
		clave = "clave-de-laboratorio-no-usar-fuera"
	}

	p := &pasarela{
		claveComercio: []byte(clave),
		bitacora:      log.New(os.Stdout, "[pasarela] ", log.LstdFlags|log.LUTC),
		comprobantes:  []Comprobante{},
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /salud", p.salud)
	mux.HandleFunc("POST /api/cobros", p.autenticar(p.crearCobro))
	mux.HandleFunc("GET /api/cobros", p.autenticar(p.listarCobros))

	servidor := &http.Server{
		Addr:              ":8080",
		Handler:           p.trazar(mux),
		ReadHeaderTimeout: 5 * time.Second,
	}
	p.bitacora.Println("pasarela de pagos escuchando en :8080")
	log.Fatal(servidor.ListenAndServe())
}

func (p *pasarela) trazar(siguiente http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var copia []byte
		if r.Body != nil {
			copia, _ = io.ReadAll(io.LimitReader(r.Body, 8192))
			r.Body = io.NopCloser(bytes.NewReader(copia))
		}
		inicio := time.Now()
		p.bitacora.Printf("peticion metodo=%s ruta=%s origen=%s clave=%s cuerpo=%s",
			r.Method, r.URL.Path, r.RemoteAddr, r.Header.Get("X-Clave-Comercio"), string(copia))
		siguiente.ServeHTTP(w, r)
		p.bitacora.Printf("respuesta ruta=%s duracion=%s", r.URL.Path, time.Since(inicio))
	})
}

func (p *pasarela) autenticar(siguiente http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		recibida := []byte(r.Header.Get("X-Clave-Comercio"))
		if subtle.ConstantTimeCompare(recibida, p.claveComercio) != 1 {
			fallo(w, http.StatusUnauthorized, "clave de comercio invalida")
			return
		}
		siguiente(w, r)
	}
}

func responder(w http.ResponseWriter, codigo int, cuerpo any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(codigo)
	_ = json.NewEncoder(w).Encode(cuerpo)
}

func fallo(w http.ResponseWriter, codigo int, mensaje string) {
	responder(w, codigo, map[string]string{"error": mensaje})
}

func (p *pasarela) salud(w http.ResponseWriter, r *http.Request) {
	responder(w, http.StatusOK, map[string]string{"servicio": "pasarela-pagos", "estado": "arriba"})
}

func (p *pasarela) crearCobro(w http.ResponseWriter, r *http.Request) {
	var s SolicitudCobro
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&s); err != nil {
		fallo(w, http.StatusBadRequest, "cuerpo invalido")
		return
	}
	if err := validar(s); err != "" {
		fallo(w, http.StatusBadRequest, err)
		return
	}

	c := Comprobante{
		Folio:        aleatorio(8),
		Estado:       "aprobado",
		TarjetaFinal: enmascarar(s.NumeroTarjeta),
		Monto:        s.Monto,
		Concepto:     s.Concepto,
		Sello:        aleatorio(16),
	}

	p.mu.Lock()
	p.comprobantes = append(p.comprobantes, c)
	p.mu.Unlock()

	responder(w, http.StatusCreated, c)
}

func (p *pasarela) listarCobros(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	lista := make([]Comprobante, len(p.comprobantes))
	copy(lista, p.comprobantes)
	p.mu.Unlock()
	responder(w, http.StatusOK, map[string]any{"total": len(lista), "comprobantes": lista})
}

func validar(s SolicitudCobro) string {
	digitos := soloDigitos(s.NumeroTarjeta)
	if len(digitos) < 13 || len(digitos) > 19 || !luhn(digitos) {
		return "numero de tarjeta invalido"
	}
	if len(s.CVV) < 3 || len(s.CVV) > 4 || soloDigitos(s.CVV) != s.CVV {
		return "cvv invalido"
	}
	if s.MesExpira < 1 || s.MesExpira > 12 || s.AnioExpira < 2026 || s.AnioExpira > 2040 {
		return "fecha de expiracion invalida"
	}
	if strings.TrimSpace(s.Titular) == "" || len(s.Titular) > 80 {
		return "titular invalido"
	}
	if s.Monto <= 0 || s.Monto > 500000 {
		return "monto invalido"
	}
	if len(s.Concepto) > 120 {
		return "concepto demasiado largo"
	}
	return ""
}

func soloDigitos(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r >= '0' && r <= '9' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func luhn(digitos string) bool {
	suma := 0
	doble := false
	for i := len(digitos) - 1; i >= 0; i-- {
		d := int(digitos[i] - '0')
		if doble {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		suma += d
		doble = !doble
	}
	return suma%10 == 0
}

func enmascarar(numero string) string {
	d := soloDigitos(numero)
	if len(d) < 4 {
		return "****"
	}
	return "**** **** **** " + d[len(d)-4:]
}

func aleatorio(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return strings.Repeat("0", n*2)
	}
	return hex.EncodeToString(b)
}
