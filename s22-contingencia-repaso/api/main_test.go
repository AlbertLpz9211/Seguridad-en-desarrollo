// ============================================================================
//  main_test.go  ·  Pruebas del laboratorio S22
// ----------------------------------------------------------------------------
//  Pruebas de tabla y con httptest. Ninguna tumba el servicio: el panico de
//  CWE-248 se demuestra en clase con una peticion normal, y aqui se comprueba
//  la CONDICION que lo provoca (CWE-754) y que el modo seguro la atrapa.
// ============================================================================

package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func nuevaMesa() *mesa {
	return &mesa{
		tickets: map[int]*Ticket{
			9001: {ID: 9001, Asunto: "No puedo entrar", Estado: "abierto", Alumno: "ana.ramirez"},
		},
		sesion: map[string]string{},
		csrf:   map[string]string{},
	}
}

// abrir devuelve la cookie de sesion y el token anti-CSRF.
func abrir(t *testing.T, m *mesa) (*http.Cookie, string) {
	t.Helper()
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/api/sesion",
		strings.NewReader(`{"usuario":"mesa.control","clave":"Ventanilla-04","curp":"RORY940312MNTMRS08"}`))
	m.abrirSesion(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("abrirSesion dio %d: %s", w.Code, w.Body.String())
	}
	cookies := w.Result().Cookies()
	if len(cookies) == 0 {
		t.Fatal("no se emitio cookie de sesion")
	}
	var cuerpo map[string]string
	_ = json.Unmarshal(w.Body.Bytes(), &cuerpo)
	return cookies[0], cuerpo["token_csrf"]
}

// ---- CWE-532 ---------------------------------------------------------------

// La bitacora del modo inseguro contiene la clave y la CURP del cuerpo y la
// cookie completa; la del modo seguro, ninguna de las tres.
func TestLaBitacoraNoDebeLlevarDatosSensibles(t *testing.T) {
	casos := []struct {
		modoInseguro bool
		debeAparecer bool
	}{{true, true}, {false, false}}

	for _, c := range casos {
		inseguro = c.modoInseguro
		m := nuevaMesa()

		var registro strings.Builder
		anterior := salidaRegistro(&registro)

		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, "/api/sesion",
			strings.NewReader(`{"usuario":"mesa.control","clave":"Ventanilla-04","curp":"RORY940312MNTMRS08"}`))
		r.AddCookie(&http.Cookie{Name: "sesion", Value: "cookie-secreta-de-prueba-123456"})
		m.trazar(http.HandlerFunc(m.abrirSesion)).ServeHTTP(w, r)

		restaurarRegistro(anterior)
		texto := registro.String()

		for _, secreto := range []string{"Ventanilla-04", "RORY940312MNTMRS08", "cookie-secreta-de-prueba-123456"} {
			aparece := strings.Contains(texto, secreto)
			if aparece != c.debeAparecer {
				t.Errorf("modo inseguro=%v: %q aparece=%v, se esperaba %v\nbitacora:\n%s",
					c.modoInseguro, secreto, aparece, c.debeAparecer, texto)
			}
		}
		// En los dos modos debe quedar constancia de que hubo peticion.
		if !strings.Contains(texto, "/api/sesion") {
			t.Errorf("modo inseguro=%v: la bitacora deberia registrar la ruta", c.modoInseguro)
		}
	}
}

func TestPrefijoNoRevelaLaCookie(t *testing.T) {
	casos := map[string]string{
		"":                 "(sin sesion)",
		"abc":              "******",
		"abcdef":           "******",
		"abcdef1234567890": "abcdef…",
	}
	for entrada, esperado := range casos {
		if obtenido := prefijo(entrada); obtenido != esperado {
			t.Errorf("prefijo(%q) = %q, se esperaba %q", entrada, obtenido, esperado)
		}
	}
}

// ---- CWE-754 y CWE-248 -----------------------------------------------------

// El modo seguro RECHAZA la peticion que en modo inseguro provoca el panico.
// Comprobar esto es el objetivo: la correccion de CWE-754 es la validacion.
func TestModoSeguroRechazaLaListaVacia(t *testing.T) {
	inseguro = false
	m := nuevaMesa()
	cookie, _ := abrir(t, m)

	casos := map[string]int{
		`{"canales":[]}`:               http.StatusBadRequest,
		`{}`:                           http.StatusBadRequest,
		`{"canales":["telegrama"]}`:    http.StatusBadRequest,
		`{"canales":["correo"]}`:       http.StatusAccepted,
		`{"canales":["correo","sms"]}`: http.StatusAccepted,
	}
	for cuerpo, esperado := range casos {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, "/api/tickets/9001/notificar", strings.NewReader(cuerpo))
		r.SetPathValue("id", "9001")
		r.AddCookie(cookie)
		m.notificar(w, r)
		if w.Code != esperado {
			t.Errorf("%s dio %d, se esperaba %d (%s)", cuerpo, w.Code, esperado, w.Body.String())
		}
	}
}

// La condicion que provoca el panico, aislada como funcion pura: indexar el
// primer elemento de una lista que puede venir vacia.
func TestIndexarListaVaciaEsLaCondicionDelPanico(t *testing.T) {
	casos := []struct {
		canales []string
		seguro  bool
	}{
		{nil, false},
		{[]string{}, false},
		{[]string{"correo"}, true},
	}
	for _, c := range casos {
		puedeIndexar := len(c.canales) > 0
		if puedeIndexar != c.seguro {
			t.Errorf("canales=%v: puedeIndexar=%v, se esperaba %v", c.canales, puedeIndexar, c.seguro)
		}
	}
}

// ---- CWE-352 ---------------------------------------------------------------

func TestCerrarTicketExigeTokenAntiCSRFEnModoSeguro(t *testing.T) {
	inseguro = false
	m := nuevaMesa()
	cookie, token := abrir(t, m)
	if token == "" {
		t.Fatal("el modo seguro debe entregar un token anti-CSRF")
	}

	// Sin token: 403.
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/api/tickets/9001/cerrar", nil)
	r.SetPathValue("id", "9001")
	r.AddCookie(cookie)
	m.cerrarTicket(w, r)
	if w.Code != http.StatusForbidden {
		t.Errorf("sin token anti-CSRF se esperaba 403, dio %d", w.Code)
	}

	// Con token equivocado: 403.
	w = httptest.NewRecorder()
	r = httptest.NewRequest(http.MethodPost, "/api/tickets/9001/cerrar", nil)
	r.SetPathValue("id", "9001")
	r.AddCookie(cookie)
	r.Header.Set("X-Token-CSRF", "0000000000000000")
	m.cerrarTicket(w, r)
	if w.Code != http.StatusForbidden {
		t.Errorf("con token equivocado se esperaba 403, dio %d", w.Code)
	}

	// Con el token correcto: 200.
	w = httptest.NewRecorder()
	r = httptest.NewRequest(http.MethodPost, "/api/tickets/9001/cerrar", nil)
	r.SetPathValue("id", "9001")
	r.AddCookie(cookie)
	r.Header.Set("X-Token-CSRF", token)
	m.cerrarTicket(w, r)
	if w.Code != http.StatusOK {
		t.Errorf("con el token correcto se esperaba 200, dio %d (%s)", w.Code, w.Body.String())
	}
}

// En modo inseguro basta la cookie: eso es exactamente CWE-352.
func TestModoInseguroCierraSoloConLaCookie(t *testing.T) {
	inseguro = true
	m := nuevaMesa()
	cookie, _ := abrir(t, m)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/api/tickets/9001/cerrar", nil)
	r.SetPathValue("id", "9001")
	r.AddCookie(cookie)
	m.cerrarTicket(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("se esperaba 200 (el fallo existe), dio %d", w.Code)
	}
}

// La cookie del modo inseguro sale con SameSite=None; la del seguro, con Lax.
func TestAtributoSameSiteDeLaCookie(t *testing.T) {
	casos := []struct {
		modoInseguro bool
		esperado     http.SameSite
	}{
		{true, http.SameSiteNoneMode},
		{false, http.SameSiteLaxMode},
	}
	for _, c := range casos {
		inseguro = c.modoInseguro
		m := nuevaMesa()
		w := httptest.NewRecorder()
		m.abrirSesion(w, httptest.NewRequest(http.MethodPost, "/api/sesion",
			strings.NewReader(`{"usuario":"mesa.control","clave":"Ventanilla-04"}`)))
		cookies := w.Result().Cookies()
		if len(cookies) == 0 {
			t.Fatalf("modo inseguro=%v: no hubo cookie", c.modoInseguro)
		}
		if cookies[0].SameSite != c.esperado {
			t.Errorf("modo inseguro=%v: SameSite=%v, se esperaba %v",
				c.modoInseguro, cookies[0].SameSite, c.esperado)
		}
		if !cookies[0].HttpOnly {
			t.Errorf("modo inseguro=%v: la cookie deberia ser HttpOnly", c.modoInseguro)
		}
	}
}

// ---- CWE-79 ----------------------------------------------------------------

// El panel inseguro devuelve la etiqueta tal cual; el seguro la escapa.
func TestPanelEscapaSoloEnModoSeguro(t *testing.T) {
	const entrada = `<b>hola</b>`
	casos := []struct {
		modoInseguro bool
		crudo        bool
	}{{true, true}, {false, false}}

	for _, c := range casos {
		inseguro = c.modoInseguro
		m := nuevaMesa()
		w := httptest.NewRecorder()
		m.panel(w, httptest.NewRequest(http.MethodGet, "/panel?mensaje="+entrada, nil))

		cuerpo, _ := io.ReadAll(w.Result().Body)
		texto := string(cuerpo)
		tieneCrudo := strings.Contains(texto, entrada)
		if tieneCrudo != c.crudo {
			t.Errorf("modo inseguro=%v: la etiqueta cruda aparece=%v, se esperaba %v\n%s",
				c.modoInseguro, tieneCrudo, c.crudo, texto)
		}
		if !c.modoInseguro && !strings.Contains(texto, "&lt;b&gt;hola&lt;/b&gt;") {
			t.Errorf("el modo seguro deberia escapar a &lt;b&gt;, salio:\n%s", texto)
		}
	}
}

func TestEscaparManualCubreLosCincoCaracteres(t *testing.T) {
	casos := map[string]string{
		"<":    "&lt;",
		">":    "&gt;",
		"&":    "&amp;",
		"'":    "&#39;",
		`"`:    "&#34;",
		"hola": "hola",
	}
	for entrada, esperado := range casos {
		if obtenido := escaparManual(entrada); obtenido != esperado {
			t.Errorf("escaparManual(%q) = %q, se esperaba %q", entrada, obtenido, esperado)
		}
	}
}

// ---- Sesion ----------------------------------------------------------------

func TestSinSesionTodoSeRechaza(t *testing.T) {
	inseguro = false
	m := nuevaMesa()
	rutas := []struct {
		nombre    string
		manejador func(http.ResponseWriter, *http.Request)
	}{
		{"listarTickets", m.listarTickets},
		{"cerrarTicket", m.cerrarTicket},
		{"notificar", m.notificar},
	}
	for _, ruta := range rutas {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, "/api/tickets/9001/cerrar", strings.NewReader(`{}`))
		r.SetPathValue("id", "9001")
		ruta.manejador(w, r)
		if w.Code != http.StatusUnauthorized {
			t.Errorf("%s sin sesion dio %d, se esperaba 401", ruta.nombre, w.Code)
		}
	}
}
