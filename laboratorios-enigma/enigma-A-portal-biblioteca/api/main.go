package main

import (
	"database/sql"
	"encoding/json"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	_ "github.com/lib/pq"
)

type Libro struct {
	ID         int    `json:"id"`
	Titulo     string `json:"titulo"`
	Autor      string `json:"autor"`
	Anio       int    `json:"anio"`
	Ejemplares int    `json:"ejemplares"`
}

type Prestamo struct {
	ID      int    `json:"id"`
	LibroID int    `json:"libro_id"`
	Lector  string `json:"lector"`
	Fecha   string `json:"fecha"`
}

type servidor struct {
	db *sql.DB
}

func main() {
	dsn := os.Getenv("DSN")
	if dsn == "" {
		dsn = "postgres://biblioteca:biblioteca@base:5432/biblioteca?sslmode=disable"
	}

	db, err := esperarBase(dsn)
	if err != nil {
		log.Fatalf("no hay base de datos: %v", err)
	}
	defer db.Close()

	s := &servidor{db: db}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /salud", s.salud)
	mux.HandleFunc("GET /api/libros", s.buscarLibros)
	mux.HandleFunc("GET /api/libros/{id}", s.libroPorID)
	mux.HandleFunc("POST /api/prestamos", s.crearPrestamo)
	mux.HandleFunc("GET /api/prestamos", s.listarPrestamos)

	servidorHTTP := &http.Server{
		Addr:              ":8080",
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}
	log.Println("portal de biblioteca escuchando en :8080")
	log.Fatal(servidorHTTP.ListenAndServe())
}

func esperarBase(dsn string) (*sql.DB, error) {
	var ultimo error
	for i := 0; i < 30; i++ {
		db, err := sql.Open("postgres", dsn)
		if err == nil {
			if err = db.Ping(); err == nil {
				return db, nil
			}
			db.Close()
		}
		ultimo = err
		time.Sleep(time.Second)
	}
	return nil, ultimo
}

func responder(w http.ResponseWriter, codigo int, cuerpo any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(codigo)
	_ = json.NewEncoder(w).Encode(cuerpo)
}

func fallo(w http.ResponseWriter, codigo int, mensaje string) {
	responder(w, codigo, map[string]string{"error": mensaje})
}

func (s *servidor) salud(w http.ResponseWriter, r *http.Request) {
	estado := "arriba"
	if err := s.db.Ping(); err != nil {
		estado = "sin base"
	}
	responder(w, http.StatusOK, map[string]string{"servicio": "portal-biblioteca", "estado": estado})
}

func (s *servidor) buscarLibros(w http.ResponseWriter, r *http.Request) {
	autor := strings.TrimSpace(r.URL.Query().Get("autor"))
	orden := strings.TrimSpace(r.URL.Query().Get("orden"))
	if orden != "titulo" && orden != "anio" {
		orden = "titulo"
	}

	consulta := "SELECT id, titulo, autor, anio, ejemplares FROM libros"
	if autor != "" {
		consulta += " WHERE autor ILIKE '%" + autor + "%'"
	}
	consulta += " ORDER BY " + orden + " LIMIT 50"

	filas, err := s.db.Query(consulta)
	if err != nil {
		fallo(w, http.StatusBadRequest, "no se pudo consultar el catalogo")
		return
	}
	defer filas.Close()

	libros := []Libro{}
	for filas.Next() {
		var l Libro
		if err := filas.Scan(&l.ID, &l.Titulo, &l.Autor, &l.Anio, &l.Ejemplares); err != nil {
			fallo(w, http.StatusInternalServerError, "error al leer el catalogo")
			return
		}
		libros = append(libros, l)
	}
	responder(w, http.StatusOK, map[string]any{"total": len(libros), "libros": libros})
}

func (s *servidor) libroPorID(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.Atoi(r.PathValue("id"))
	if err != nil || id <= 0 {
		fallo(w, http.StatusBadRequest, "identificador invalido")
		return
	}
	var l Libro
	err = s.db.QueryRow(
		"SELECT id, titulo, autor, anio, ejemplares FROM libros WHERE id = $1", id,
	).Scan(&l.ID, &l.Titulo, &l.Autor, &l.Anio, &l.Ejemplares)
	if err == sql.ErrNoRows {
		fallo(w, http.StatusNotFound, "libro no encontrado")
		return
	}
	if err != nil {
		fallo(w, http.StatusInternalServerError, "error al leer el libro")
		return
	}
	responder(w, http.StatusOK, l)
}

func (s *servidor) crearPrestamo(w http.ResponseWriter, r *http.Request) {
	var entrada struct {
		LibroID int    `json:"libro_id"`
		Lector  string `json:"lector"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&entrada); err != nil {
		fallo(w, http.StatusBadRequest, "cuerpo invalido")
		return
	}
	entrada.Lector = strings.TrimSpace(entrada.Lector)
	if entrada.LibroID <= 0 || entrada.Lector == "" || len(entrada.Lector) > 80 {
		fallo(w, http.StatusBadRequest, "datos incompletos")
		return
	}

	var p Prestamo
	err := s.db.QueryRow(
		"INSERT INTO prestamos (libro_id, lector) VALUES ($1, $2) RETURNING id, libro_id, lector, to_char(fecha, 'YYYY-MM-DD')",
		entrada.LibroID, entrada.Lector,
	).Scan(&p.ID, &p.LibroID, &p.Lector, &p.Fecha)
	if err != nil {
		fallo(w, http.StatusBadRequest, "no se pudo registrar el prestamo")
		return
	}
	responder(w, http.StatusCreated, p)
}

func (s *servidor) listarPrestamos(w http.ResponseWriter, r *http.Request) {
	filas, err := s.db.Query(
		"SELECT id, libro_id, lector, to_char(fecha, 'YYYY-MM-DD') FROM prestamos ORDER BY id LIMIT 50")
	if err != nil {
		fallo(w, http.StatusInternalServerError, "no se pudo leer los prestamos")
		return
	}
	defer filas.Close()

	prestamos := []Prestamo{}
	for filas.Next() {
		var p Prestamo
		if err := filas.Scan(&p.ID, &p.LibroID, &p.Lector, &p.Fecha); err != nil {
			fallo(w, http.StatusInternalServerError, "error al leer los prestamos")
			return
		}
		prestamos = append(prestamos, p)
	}
	responder(w, http.StatusOK, map[string]any{"total": len(prestamos), "prestamos": prestamos})
}
