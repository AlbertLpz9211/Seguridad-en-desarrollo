// =============================================================================
//  main_test.go  ·  Pruebas del laboratorio S16 (go test ./...)
//  Cada prueba arma el servidor EN MEMORIA con httptest: no abre puertos ni
//  toca la red. Demuestran que el fallo existe en MODO=inseguro y que
//  desaparece en MODO=seguro.
// =============================================================================

package main

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

var secretoPrueba = []byte("secreto-de-prueba-de-32-bytes-ok!")

// pedirLogin hace POST /login y devuelve el codigo HTTP y el token (si hubo).
func pedirLogin(t *testing.T, h http.Handler, usuario, clave string) (int, string) {
	t.Helper()
	cuerpo := `{"usuario":"` + usuario + `","contrasena":"` + clave + `"}`
	req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(cuerpo))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var r struct {
		Token string `json:"token"`
	}
	_ = json.NewDecoder(rec.Body).Decode(&r)
	return rec.Code, r.Token
}

// pedirCalificaciones hace GET /calificaciones con el token dado.
func pedirCalificaciones(t *testing.T, h http.Handler, token string) (int, []calificacion) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/calificaciones", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var r struct {
		Calificaciones []calificacion `json:"calificaciones"`
	}
	_ = json.NewDecoder(rec.Body).Decode(&r)
	return rec.Code, r.Calificaciones
}

// forjarAlgNone arma un token SIN firma: cabecera {"alg":"none"}.
func forjarAlgNone(sub, rol string, exp int64) string {
	b := base64.RawURLEncoding
	cab := b.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`))
	rec, _ := json.Marshal(map[string]any{"sub": sub, "rol": rol, "exp": exp})
	return cab + "." + b.EncodeToString(rec) + "."
}

// tokenFirmado emite un HS256 legitimo con el secreto dado y la expiracion dada.
func tokenFirmado(t *testing.T, secreto []byte, sub, rol string, exp time.Time) string {
	t.Helper()
	rc := reclamos{Rol: rol, RegisteredClaims: jwt.RegisteredClaims{
		Subject: sub, Issuer: emisor, Audience: jwt.ClaimStrings{audiencia},
		IssuedAt: jwt.NewNumericDate(exp.Add(-vidaToken)), ExpiresAt: jwt.NewNumericDate(exp),
	}}
	s, err := jwt.NewWithClaims(jwt.SigningMethodHS256, rc).SignedString(secreto)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

var diccionario = []string{"123456", "password", "12345678", "admin", "escuela2026", "bruno",
	"letmein", "111111", "abc123", "iloveyou", "monkey", "dragon", "qwerty123"}

// --- CWE-307 -----------------------------------------------------------------

func TestCWE307_Inseguro_FuerzaBrutaEncuentraLaContrasena(t *testing.T) {
	h := nuevoServidor("inseguro", secretoPrueba).rutas()
	for i, clave := range diccionario {
		codigo, token := pedirLogin(t, h, "bruno", clave)
		if codigo == http.StatusTooManyRequests {
			t.Fatalf("intento %d limitado: en modo inseguro no deberia haber limite", i+1)
		}
		if codigo == http.StatusOK {
			if clave != "qwerty123" || token == "" {
				t.Fatalf("acierto inesperado con %q", clave)
			}
			return // el ataque funciono: ESO demuestra la debilidad
		}
	}
	t.Fatal("la fuerza bruta no encontro la contrasena")
}

func TestCWE307_Seguro_SextoIntentoRecibe429(t *testing.T) {
	h := nuevoServidor("seguro", secretoPrueba).rutas()
	for i := 1; i <= 5; i++ {
		if c, _ := pedirLogin(t, h, "bruno", "incorrecta"); c != http.StatusUnauthorized {
			t.Fatalf("intento %d: codigo %d, se esperaba 401", i, c)
		}
	}
	// Al sexto intento, AUNQUE la contrasena sea la correcta, se responde 429.
	if c, token := pedirLogin(t, h, "bruno", "qwerty123"); c != http.StatusTooManyRequests || token != "" {
		t.Fatalf("sexto intento: codigo %d token %q, se esperaba 429 sin token", c, token)
	}
}

func TestCWE307_Seguro_LimitePorIPFrenaRotacionDeUsuarios(t *testing.T) {
	h := nuevoServidor("seguro", secretoPrueba).rutas()
	// 20 intentos con usuarios distintos (password spraying) desde la misma IP.
	for i := 0; i < 20; i++ {
		if c, _ := pedirLogin(t, h, "usuario"+string(rune('a'+i)), "123456"); c != http.StatusUnauthorized {
			t.Fatalf("intento %d: codigo %d, se esperaba 401", i+1, c)
		}
	}
	if c, _ := pedirLogin(t, h, "otro", "123456"); c != http.StatusTooManyRequests {
		t.Fatalf("intento 21: codigo %d, se esperaba 429 por IP", c)
	}
}

// --- CWE-287 -----------------------------------------------------------------

func TestCWE287_Inseguro_AceptaAlgNone(t *testing.T) {
	h := nuevoServidor("inseguro", secretoPrueba).rutas()
	codigo, cal := pedirCalificaciones(t, h, forjarAlgNone("bruno", "docente", time.Now().Add(time.Hour).Unix()))
	if codigo != http.StatusOK || len(cal) != 4 {
		t.Fatalf("codigo %d, %d calificaciones; se esperaba 200 con las 4 (escalada a docente)", codigo, len(cal))
	}
}

func TestCWE287_Seguro_RechazaAlgNone(t *testing.T) {
	h := nuevoServidor("seguro", secretoPrueba).rutas()
	if c, _ := pedirCalificaciones(t, h, forjarAlgNone("bruno", "docente", time.Now().Add(time.Hour).Unix())); c != http.StatusUnauthorized {
		t.Fatalf("codigo %d, se esperaba 401", c)
	}
}

func TestCWE287_Inseguro_AceptaTokenExpirado(t *testing.T) {
	h := nuevoServidor("inseguro", secretoPrueba).rutas()
	viejo := tokenFirmado(t, secretoPrueba, "ana", "alumno", time.Now().Add(-365*24*time.Hour))
	if c, _ := pedirCalificaciones(t, h, viejo); c != http.StatusOK {
		t.Fatalf("codigo %d, se esperaba 200 (el inseguro no revisa exp)", c)
	}
}

func TestCWE287_Seguro_RechazaTokenExpirado(t *testing.T) {
	h := nuevoServidor("seguro", secretoPrueba).rutas()
	viejo := tokenFirmado(t, secretoPrueba, "ana", "alumno", time.Now().Add(-365*24*time.Hour))
	if c, _ := pedirCalificaciones(t, h, viejo); c != http.StatusUnauthorized {
		t.Fatalf("codigo %d, se esperaba 401", c)
	}
}

func TestCWE287_AmbosModos_RechazanFirmaConOtroSecreto(t *testing.T) {
	for _, modo := range []string{"inseguro", "seguro"} {
		h := nuevoServidor(modo, secretoPrueba).rutas()
		ajeno := tokenFirmado(t, []byte("otro-secreto-que-no-es-el-del-servidor"), "bruno", "docente", time.Now().Add(time.Hour))
		if c, _ := pedirCalificaciones(t, h, ajeno); c != http.StatusUnauthorized {
			t.Fatalf("modo %s: codigo %d, se esperaba 401", modo, c)
		}
	}
}

// --- Flujo legitimo: el arreglo no rompe el uso normal ------------------------

func TestFlujoLegitimo_AlumnoSoloVeLoSuyo(t *testing.T) {
	for _, modo := range []string{"inseguro", "seguro"} {
		h := nuevoServidor(modo, secretoPrueba).rutas()
		c, token := pedirLogin(t, h, "ana", "Ana#Segura-2026!")
		if c != http.StatusOK || token == "" {
			t.Fatalf("modo %s: login de ana fallo con %d", modo, c)
		}
		c, cal := pedirCalificaciones(t, h, token)
		if c != http.StatusOK || len(cal) != 2 {
			t.Fatalf("modo %s: codigo %d, %d calificaciones; se esperaban 2", modo, c, len(cal))
		}
		for _, x := range cal {
			if x.Alumno != "ana" {
				t.Fatalf("modo %s: ana vio una calificacion de %s", modo, x.Alumno)
			}
		}
	}
}

func TestSinToken_401(t *testing.T) {
	h := nuevoServidor("seguro", secretoPrueba).rutas()
	req := httptest.NewRequest(http.MethodGet, "/calificaciones", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("codigo %d, se esperaba 401", rec.Code)
	}
}
