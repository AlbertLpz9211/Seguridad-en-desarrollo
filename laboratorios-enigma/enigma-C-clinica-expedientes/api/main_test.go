package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func nueva() *clinica {
	return &clinica{clave: []byte("clave-de-prueba")}
}

func TestTokenIdaYVuelta(t *testing.T) {
	c := nueva()
	original := Sesion{Usuario: "ana.ramirez", Rol: "paciente", PacienteID: 1001,
		Expira: time.Now().UTC().Add(time.Minute).Unix()}
	token, err := c.firmar(original)
	if err != nil {
		t.Fatalf("no se pudo firmar: %v", err)
	}
	s, ok := c.verificar(token)
	if !ok {
		t.Fatal("el token recien firmado deberia ser valido")
	}
	if s.Usuario != original.Usuario || s.Rol != original.Rol || s.PacienteID != original.PacienteID {
		t.Errorf("la sesion no sobrevivio al viaje: %+v", s)
	}
}

func TestTokenAlteradoSeRechaza(t *testing.T) {
	c := nueva()
	token, _ := c.firmar(Sesion{Usuario: "ana.ramirez", Rol: "paciente", PacienteID: 1001,
		Expira: time.Now().UTC().Add(time.Minute).Unix()})
	partes := strings.Split(token, ".")
	casos := map[string]string{
		"firma cambiada":  partes[0] + "." + strings.Repeat("A", len(partes[1])),
		"sin firma":       partes[0],
		"cuerpo cambiado": base64Alterado(partes[0]) + "." + partes[1],
		"vacio":           "",
	}
	for nombre, malo := range casos {
		if _, ok := c.verificar(malo); ok {
			t.Errorf("%s: el token deberia rechazarse", nombre)
		}
	}
}

func base64Alterado(s string) string {
	if s == "" {
		return s
	}
	b := []byte(s)
	if b[0] == 'e' {
		b[0] = 'f'
	} else {
		b[0] = 'e'
	}
	return string(b)
}

func TestTokenVencidoSeRechaza(t *testing.T) {
	c := nueva()
	token, _ := c.firmar(Sesion{Usuario: "ana.ramirez", Rol: "paciente", PacienteID: 1001,
		Expira: time.Now().UTC().Add(-time.Minute).Unix()})
	if _, ok := c.verificar(token); ok {
		t.Error("un token vencido deberia rechazarse")
	}
}

func TestPermisosPorRol(t *testing.T) {
	casos := []struct {
		rol      string
		permiso  string
		esperado bool
	}{
		{"paciente", "expediente:leer", true},
		{"paciente", "expediente:escribir", false},
		{"medico", "expediente:escribir", true},
		{"recepcion", "expediente:leer", false},
		{"recepcion", "cita:leer", true},
		{"intruso", "cita:leer", false},
	}
	for _, c := range casos {
		if obtenido := puede(c.rol, c.permiso); obtenido != c.esperado {
			t.Errorf("puede(%q,%q) = %v, se esperaba %v", c.rol, c.permiso, obtenido, c.esperado)
		}
	}
}

func TestSesionConCredencialesReales(t *testing.T) {
	c := nueva()
	cuerpo := strings.NewReader(`{"usuario":"ana.ramirez","clave":"Primavera2026!"}`)
	r := httptest.NewRequest(http.MethodPost, "/api/sesion", cuerpo)
	w := httptest.NewRecorder()
	c.abrirSesion(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("se esperaba 200, se obtuvo %d: %s", w.Code, w.Body.String())
	}

	malo := strings.NewReader(`{"usuario":"ana.ramirez","clave":"otra-cosa"}`)
	r = httptest.NewRequest(http.MethodPost, "/api/sesion", malo)
	w = httptest.NewRecorder()
	c.abrirSesion(w, r)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("una clave equivocada deberia dar 401, dio %d", w.Code)
	}
}

func TestRecepcionNoLeeExpedientes(t *testing.T) {
	c := nueva()
	s := Sesion{Usuario: "mesa.control", Rol: "recepcion",
		Expira: time.Now().UTC().Add(time.Minute).Unix()}
	r := httptest.NewRequest(http.MethodGet, "/api/expedientes", nil)
	w := httptest.NewRecorder()
	c.listarExpedientes(w, r, s)
	if w.Code != http.StatusForbidden {
		t.Errorf("se esperaba 403 para recepcion, se obtuvo %d", w.Code)
	}
}
