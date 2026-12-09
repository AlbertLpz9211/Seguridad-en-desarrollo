// ============================================================================
//  main_test.go  ·  Pruebas del laboratorio S21
// ----------------------------------------------------------------------------
//  Todas son pruebas de TABLA, sobre FUNCIONES PURAS o con `httptest`: ninguna
//  ataca un servicio en marcha. Cada una demuestra con valores concretos por
//  qué el motor inseguro falla y por qué el seguro no.
// ============================================================================

package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"escuela/s21/inseguro"
	"escuela/s21/seguro"
)

// Comprobación en tiempo de compilación: los dos paquetes cumplen la interfaz.
var (
	_ Motor = inseguro.Motor{}
	_ Motor = seguro.Motor{}
)

func TestLosDosMotoresSeLlamanComoSuPaquete(t *testing.T) {
	if n := (inseguro.Motor{}).Nombre(); n != "inseguro" {
		t.Errorf("el motor inseguro se llama %q", n)
	}
	if n := (seguro.Motor{}).Nombre(); n != "seguro" {
		t.Errorf("el motor seguro se llama %q", n)
	}
}

// ---- CWE-327 ---------------------------------------------------------------

// MD5 sin sal es DETERMINISTA y público: estos son los digest MD5 conocidos de
// cuatro contraseñas de uso masivo. Que la prueba pase significa que la base
// de datos del motor inseguro se revierte con una búsqueda en una tabla.
func TestMD5SinSalEsReversibleConTabla(t *testing.T) {
	motor := inseguro.Motor{}
	tabla := map[string]string{
		"password":  "5f4dcc3b5aa765d61d8327deb882cf99",
		"123456789": "25f9e794323b453885f5181f1b624d0b",
		"qwerty":    "d8578edf8458ce06fbc5bb76a58c5ca4",
		"iloveyou":  "f25a2fc72690b780b2a14e140ef6a9e0",
	}
	for clave, esperado := range tabla {
		obtenido, err := motor.HashClave(clave, "")
		if err != nil {
			t.Fatalf("HashClave(%q): %v", clave, err)
		}
		if obtenido != esperado {
			t.Errorf("HashClave(%q) = %s, se esperaba %s", clave, obtenido, esperado)
		}
	}
}

// Sin sal, dos cuentas distintas con la misma clave quedan con el mismo hash.
func TestMD5SinSalDelataClavesCompartidas(t *testing.T) {
	motor := inseguro.Motor{}
	sal1, _ := motor.NuevaSal()
	sal2, _ := motor.NuevaSal()
	a, _ := motor.HashClave("Primavera2026!", sal1)
	b, _ := motor.HashClave("Primavera2026!", sal2)
	if a != b {
		t.Fatalf("se esperaba el mismo hash (no hay sal), salieron %s y %s", a, b)
	}
}

// En el motor seguro la misma clave con sales distintas da hashes distintos.
func TestPBKDF2ConSalDaHashesDistintos(t *testing.T) {
	motor := seguro.Motor{}
	sal1, err := motor.NuevaSal()
	if err != nil {
		t.Fatalf("NuevaSal: %v", err)
	}
	sal2, err := motor.NuevaSal()
	if err != nil {
		t.Fatalf("NuevaSal: %v", err)
	}
	if sal1 == sal2 {
		t.Fatal("dos sales de 16 bytes salieron iguales")
	}
	h1, err := motor.HashClave("Primavera2026!", sal1)
	if err != nil {
		t.Fatalf("HashClave: %v", err)
	}
	h2, err := motor.HashClave("Primavera2026!", sal2)
	if err != nil {
		t.Fatalf("HashClave: %v", err)
	}
	if h1 == h2 {
		t.Error("la misma clave con sales distintas no debería dar el mismo hash")
	}
	if len(h1) != 64 {
		t.Errorf("el hash debería medir 64 caracteres hex, mide %d", len(h1))
	}
}

// Con la MISMA sal sí se reproduce: así funciona el inicio de sesión.
func TestPBKDF2EsReproducibleConLaMismaSal(t *testing.T) {
	motor := seguro.Motor{}
	sal, _ := motor.NuevaSal()
	h1, _ := motor.HashClave("Primavera2026!", sal)
	h2, _ := motor.HashClave("Primavera2026!", sal)
	if h1 != h2 {
		t.Error("la misma clave con la misma sal debe dar el mismo hash")
	}
	if otra, _ := motor.HashClave("Primavera2026?", sal); otra == h1 {
		t.Error("claves distintas no deben dar el mismo hash")
	}
}

// SHA-1 mide 40 caracteres hex; SHA-256, 64. La longitud delata el algoritmo.
func TestSelloSegunElMotor(t *testing.T) {
	casos := []struct {
		motor     Motor
		algoritmo string
		largo     int
	}{
		{inseguro.Motor{}, "sha1", 40},
		{seguro.Motor{}, "sha256", 64},
	}
	for _, c := range casos {
		alg, sello := c.motor.Sello([]byte("Constancia de beca 2026"))
		if alg != c.algoritmo {
			t.Errorf("motor %s: algoritmo %q, se esperaba %q", c.motor.Nombre(), alg, c.algoritmo)
		}
		if len(sello) != c.largo {
			t.Errorf("motor %s: sello de %d caracteres, se esperaban %d", c.motor.Nombre(), len(sello), c.largo)
		}
	}
}

// ---- CWE-330 ---------------------------------------------------------------

// El corazón de CWE-330: la MISMA semilla reproduce el MISMO token.
func TestMathRandEsReproducibleConLaMismaSemilla(t *testing.T) {
	motor := inseguro.Motor{}
	const semilla int64 = 1765238400
	primero := motor.TokenRecuperacion(semilla)
	segundo := motor.TokenRecuperacion(semilla)
	if primero != segundo {
		t.Fatalf("math/rand debería repetirse: %s != %s", primero, segundo)
	}
	if len(primero) != 6 {
		t.Errorf("el token inseguro debería medir 6 dígitos, mide %d", len(primero))
	}
	t.Logf("semilla %d -> token %s (siempre el mismo)", semilla, primero)
}

// Una ventana de 60 segundos da como máximo 60 tokens posibles: el espacio de
// búsqueda real no es 1 000 000, es 60.
func TestMathRandTieneEspacioDeBusquedaDiminuto(t *testing.T) {
	motor := inseguro.Motor{}
	const base int64 = 1765238400
	vistos := map[string]bool{}
	for s := base; s < base+60; s++ {
		vistos[motor.TokenRecuperacion(s)] = true
	}
	if len(vistos) > 60 {
		t.Fatalf("se esperaban 60 tokens o menos, salieron %d", len(vistos))
	}
	t.Logf("60 semillas consecutivas -> %d tokens distintos (espacio nominal: 1000000)", len(vistos))
}

// crypto/rand no se repite y el token es mucho más largo.
func TestCryptoRandNoSeRepite(t *testing.T) {
	motor := seguro.Motor{}
	vistos := map[string]bool{}
	for i := 0; i < 200; i++ {
		token := motor.TokenRecuperacion(0)
		if len(token) != 64 {
			t.Fatalf("el token seguro debería medir 64 caracteres hex, mide %d", len(token))
		}
		if vistos[token] {
			t.Fatalf("crypto/rand repitió un token de 32 bytes: %s", token)
		}
		vistos[token] = true
	}
	// Dos llamadas con la MISMA semilla deben diferir: la semilla se ignora.
	// Se guardan en variables para que staticcheck no lea una comparación de
	// expresiones idénticas (SA4000).
	conSemilla := motor.TokenRecuperacion(42)
	otraConLaMismaSemilla := motor.TokenRecuperacion(42)
	if conSemilla == otraConLaMismaSemilla {
		t.Error("en el motor seguro la semilla no debe influir")
	}
}

func TestEnteroSeguroRespetaElLimite(t *testing.T) {
	for i := 0; i < 100; i++ {
		n, err := seguro.EnteroSeguro(10)
		if err != nil {
			t.Fatalf("EnteroSeguro: %v", err)
		}
		if n < 0 || n > 9 {
			t.Fatalf("EnteroSeguro(10) devolvió %d, fuera de [0,9]", n)
		}
	}
}

// ---- CWE-78 ----------------------------------------------------------------

// No se ejecuta nada: se comprueba que la etiqueta entra en la orden SIN
// neutralizar. Si el texto aparece tal cual en la cadena que recibe `sh -c`,
// el intérprete lo leerá como sintaxis.
func TestOrdenInseguraInsertaLaEtiquetaSinNeutralizar(t *testing.T) {
	metacaracteres := []string{";", "|", "&", "$(", "`", "\n", ">"}
	for _, m := range metacaracteres {
		etiqueta := "becas" + m + "resto"
		orden := inseguro.OrdenRespaldo(etiqueta)
		if !strings.Contains(orden, etiqueta) {
			t.Errorf("la orden debería contener %q tal cual; salió: %s", etiqueta, orden)
		}
	}
}

// El motor seguro rechaza todo lo que no sea letras, dígitos, '-' y '_'.
func TestMotorSeguroRechazaEtiquetasPeligrosas(t *testing.T) {
	motor := seguro.Motor{}
	rechazar := []string{
		"becas;id",
		"becas|cat",
		"becas && echo",
		"becas$(date)",
		"becas`date`",
		"becas resto",
		"../../etc/passwd",
		"becas\nsegunda",
		"",
		strings.Repeat("a", 41),
	}
	for _, etiqueta := range rechazar {
		if _, _, err := motor.NombreRespaldo(etiqueta); err == nil {
			t.Errorf("la etiqueta %q debería rechazarse", etiqueta)
		}
	}
}

func TestMotorSeguroAceptaEtiquetasValidas(t *testing.T) {
	motor := seguro.Motor{}
	aceptar := []string{"becas", "becas-2026", "becas_enero", "A1", strings.Repeat("a", 40)}
	for _, etiqueta := range aceptar {
		nombre, orden, err := motor.NombreRespaldo(etiqueta)
		if err != nil {
			t.Errorf("la etiqueta %q debería aceptarse, dio: %v", etiqueta, err)
			continue
		}
		if !strings.HasPrefix(nombre, "respaldo-"+etiqueta+"-") || !strings.HasSuffix(nombre, ".tar.gz") {
			t.Errorf("nombre inesperado para %q: %s", etiqueta, nombre)
		}
		if strings.Contains(orden, "sh -c") {
			t.Errorf("el motor seguro no debe invocar un intérprete, dijo: %s", orden)
		}
	}
}

// ---- El servidor, con los dos motores --------------------------------------

func TestRegistroYSesionFuncionanConLosDosMotores(t *testing.T) {
	for _, motor := range []Motor{inseguro.Motor{}, seguro.Motor{}} {
		p := &portal{motor: motor, cuenta: map[string]Cuenta{}}

		w := httptest.NewRecorder()
		p.registro(w, httptest.NewRequest(http.MethodPost, "/api/registro",
			strings.NewReader(`{"usuario":"ana.ramirez","clave":"Primavera2026!"}`)))
		if w.Code != http.StatusCreated {
			t.Fatalf("motor %s: registro dio %d: %s", motor.Nombre(), w.Code, w.Body.String())
		}

		w = httptest.NewRecorder()
		p.sesion(w, httptest.NewRequest(http.MethodPost, "/api/sesion",
			strings.NewReader(`{"usuario":"ana.ramirez","clave":"Primavera2026!"}`)))
		if w.Code != http.StatusOK {
			t.Errorf("motor %s: sesión correcta dio %d", motor.Nombre(), w.Code)
		}

		w = httptest.NewRecorder()
		p.sesion(w, httptest.NewRequest(http.MethodPost, "/api/sesion",
			strings.NewReader(`{"usuario":"ana.ramirez","clave":"otra-clave-99"}`)))
		if w.Code != http.StatusUnauthorized {
			t.Errorf("motor %s: clave equivocada dio %d, se esperaba 401", motor.Nombre(), w.Code)
		}

		w = httptest.NewRecorder()
		p.sesion(w, httptest.NewRequest(http.MethodPost, "/api/sesion",
			strings.NewReader(`{"usuario":"nadie.existe","clave":"Primavera2026!"}`)))
		if w.Code != http.StatusUnauthorized {
			t.Errorf("motor %s: cuenta inexistente dio %d, se esperaba 401", motor.Nombre(), w.Code)
		}
	}
}

func TestClaveCortaSeRechaza(t *testing.T) {
	p := &portal{motor: seguro.Motor{}, cuenta: map[string]Cuenta{}}
	casos := map[string]int{
		`{"usuario":"ana","clave":"1234567"}`:  http.StatusBadRequest,
		`{"usuario":"","clave":"12345678"}`:    http.StatusBadRequest,
		`{"usuario":"ana","clave":"12345678"}`: http.StatusCreated,
	}
	for cuerpo, esperado := range casos {
		w := httptest.NewRecorder()
		p.registro(w, httptest.NewRequest(http.MethodPost, "/api/registro", strings.NewReader(cuerpo)))
		if w.Code != esperado {
			t.Errorf("%s dio %d, se esperaba %d", cuerpo, w.Code, esperado)
		}
	}
}
