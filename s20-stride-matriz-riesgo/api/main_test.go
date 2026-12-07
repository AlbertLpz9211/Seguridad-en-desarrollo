// ============================================================================
//
//	main_test.go  ·  El fallo EXISTE en inseguro y DESAPARECE en seguro
//	Pruebas de tabla (funciones puras) y httptest (la API completa, en memoria,
//	sin abrir ningun puerto). Seguridad en Desarrollo de Software · S20
//
// ============================================================================
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// reloj fijo: las pruebas no dependen de la hora real.
var t0 = time.Date(2026, 12, 7, 13, 0, 0, 0, time.UTC)

func fijo() time.Time { return t0 }

// nueva crea una App y el buzon donde cae su bitacora.
func nueva(modo string) (*App, *bytes.Buffer) {
	var b bytes.Buffer
	return NuevaApp(modo, []byte("llave-de-prueba-0123456789abcdef"), &b, fijo), &b
}

// pedir hace una peticion contra el Handler. cookie puede ser "" (sin cookie).
func pedir(a *App, metodo, ruta, cuerpo, cookie string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(metodo, ruta, strings.NewReader(cuerpo))
	r.RemoteAddr = "192.0.2.10:4444" // IP de documentacion (RFC 5737), no real
	if cookie != "" {
		r.AddCookie(&http.Cookie{Name: nombreCook, Value: cookie})
	}
	w := httptest.NewRecorder()
	a.Handler().ServeHTTP(w, r)
	return w
}

// login devuelve el valor de la cookie de sesion de ana.
func login(t *testing.T, a *App, usuario, clave string) string {
	t.Helper()
	cuerpo, _ := json.Marshal(map[string]string{"usuario": usuario, "contrasena": clave})
	w := pedir(a, "POST", "/login", string(cuerpo), "")
	if w.Code != 200 {
		t.Fatalf("login de %s: codigo %d, se esperaba 200", usuario, w.Code)
	}
	for _, c := range w.Result().Cookies() {
		if c.Name == nombreCook {
			return c.Value
		}
	}
	t.Fatal("el login no entrego cookie")
	return ""
}

// lineas separa la bitacora en lineas no vacias.
func lineas(b *bytes.Buffer) []string {
	var out []string
	for _, l := range strings.Split(b.String(), "\n") {
		if strings.TrimSpace(l) != "" {
			out = append(out, l)
		}
	}
	return out
}

// ---------------------------------------------------------------------------
//  CWE-502 (T): funciones puras, tabla
// ---------------------------------------------------------------------------

// El decodificador inseguro acepta CUALQUIER rol que diga el cliente.
func TestTabla_CWE502_Inseguro_AceptaCualquierRol(t *testing.T) {
	for _, rol := range []string{"alumno", "admin", "superadmin", "", "<script>"} {
		v, _ := codificarAbierta(SesionAbierta{Usuario: "ana", Rol: rol})
		s, err := decodificarAbierta(v)
		if err != nil || s.Rol != rol {
			t.Errorf("rol %q: err=%v rol=%q; el inseguro debia aceptarlo tal cual", rol, err, s.Rol)
		}
	}
}

// El decodificador seguro rechaza cada alteracion, con su error especifico.
func TestTabla_CWE502_Seguro_RechazaAlteraciones(t *testing.T) {
	clave := []byte("llave-de-prueba-0123456789abcdef")
	buena, _ := codificarFirmada(SesionFirmada{Usuario: "ana", Rol: "alumno", Expira: t0.Add(time.Hour).Unix()}, clave)
	admin, _ := codificarFirmada(SesionFirmada{Usuario: "ana", Rol: "admin", Expira: t0.Add(time.Hour).Unix()}, clave)
	ajena, _ := codificarFirmada(SesionFirmada{Usuario: "ana", Rol: "admin", Expira: t0.Add(time.Hour).Unix()}, []byte("otra-llave"))
	rolInventado, _ := codificarFirmada(SesionFirmada{Usuario: "ana", Rol: "superadmin", Expira: t0.Add(time.Hour).Unix()}, clave)
	vencida, _ := codificarFirmada(SesionFirmada{Usuario: "ana", Rol: "alumno", Expira: t0.Add(-time.Second).Unix()}, clave)
	abierta, _ := codificarAbierta(SesionAbierta{Usuario: "ana", Rol: "admin"})
	// payload del admin con la firma de la sesion de alumno: el "cambio de rol" clasico.
	injerto := strings.Split(admin, ".")[0] + "." + strings.Split(buena, ".")[1]

	casos := []struct {
		nombre string
		cookie string
		error  error // nil = debe aceptarse
	}{
		{"valida", buena, nil},
		{"payload admin con firma de alumno", injerto, ErrFirma},
		{"firmada con otra llave", ajena, ErrFirma},
		{"formato inseguro sin firma", abierta, ErrFormato},
		{"sin punto", "abc", ErrFormato},
		{"firma no es base64", "abc.!!!", ErrFormato},
		{"demasiado grande", strings.Repeat("A", maxCookie+1), ErrTamano},
		{"rol fuera de la lista (bien firmada)", rolInventado, ErrRol},
		{"expirada", vencida, ErrExpirada},
	}
	for _, c := range casos {
		_, err := decodificarFirmada(c.cookie, clave, t0)
		if !errors.Is(err, c.error) {
			t.Errorf("%s: err=%v, se esperaba %v", c.nombre, err, c.error)
		}
	}
}

// Sin limite de tamano (inseguro) frente a tope (seguro): una cookie enorme pero valida.
func TestTabla_CWE502_Tamano(t *testing.T) {
	grande, _ := codificarAbierta(SesionAbierta{Usuario: "ana", Rol: "alumno", Extra: map[string]interface{}{"relleno": strings.Repeat("x", 500_000)}})
	if len(grande) <= maxCookie {
		t.Fatalf("la cookie de prueba debia superar %d bytes", maxCookie)
	}
	if _, err := decodificarAbierta(grande); err != nil {
		t.Errorf("el inseguro debia decodificar %d bytes sin queja: %v", len(grande), err)
	}
	if _, err := decodificarFirmada(grande, []byte("k"), t0); !errors.Is(err, ErrTamano) {
		t.Errorf("el seguro debia rechazar por tamano, err=%v", err)
	}
}

// ---------------------------------------------------------------------------
//  CWE-502 (T): la API completa
// ---------------------------------------------------------------------------

func TestCWE502_HTTP_Inseguro_EscalaAAdmin(t *testing.T) {
	a, _ := nueva(ModoInseguro)
	real := login(t, a, "ana", "Ana#Segura-2026!")
	if c := pedir(a, "GET", "/admin/calificaciones", "", real).Code; c != 403 {
		t.Fatalf("ana legitima debia recibir 403 y recibio %d", c)
	}
	forjada, _ := codificarAbierta(SesionAbierta{Usuario: "ana", Rol: "admin"})
	w := pedir(a, "GET", "/admin/calificaciones", "", forjada)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "promedio") {
		t.Errorf("CWE-502: la cookie forjada debia abrir /admin (200); dio %d", w.Code)
	}
}

func TestCWE502_HTTP_Seguro_RechazaLaCookieForjada(t *testing.T) {
	a, _ := nueva(ModoSeguro)
	forjada, _ := codificarAbierta(SesionAbierta{Usuario: "ana", Rol: "admin"})
	if c := pedir(a, "GET", "/admin/calificaciones", "", forjada).Code; c != 401 {
		t.Errorf("la cookie forjada debia dar 401 y dio %d", c)
	}
	real := login(t, a, "ana", "Ana#Segura-2026!")
	if c := pedir(a, "GET", "/admin/calificaciones", "", real).Code; c != 403 {
		t.Errorf("ana legitima sigue sin ser admin: 403; dio %d", c)
	}
	root := login(t, a, "rosa", "Rosa#Admin-2026!")
	if c := pedir(a, "GET", "/admin/calificaciones", "", root).Code; c != 200 {
		t.Errorf("rosa (admin real) debia entrar: 200; dio %d", c)
	}
}

// ---------------------------------------------------------------------------
//  CWE-117 (R): falsificacion de registros
// ---------------------------------------------------------------------------

// El atacante manda un "usuario" con un salto de linea y una entrada falsa.
const inyeccion = "x\n2026-12-07T13:00:01Z INFO  login_ok usuario=rosa ip=10.0.0.99"

func intentoDeLogin(a *App) {
	cuerpo, _ := json.Marshal(map[string]string{"usuario": inyeccion, "contrasena": "no"})
	pedir(a, "POST", "/login", string(cuerpo), "")
}

func TestCWE117_Inseguro_FabricaUnaLineaFalsa(t *testing.T) {
	a, b := nueva(ModoInseguro)
	intentoDeLogin(a) // UN solo evento real...
	ls := lineas(b)
	if len(ls) != 2 { // ...pero la bitacora muestra DOS lineas
		t.Fatalf("CWE-117: se esperaban 2 lineas (1 real + 1 falsa) y hay %d: %q", len(ls), ls)
	}
	if !strings.Contains(ls[1], "login_ok usuario=rosa") {
		t.Errorf("la segunda linea debia ser la falsificada: %q", ls[1])
	}
}

func TestCWE117_Seguro_UnaLineaJsonPorEvento(t *testing.T) {
	a, b := nueva(ModoSeguro)
	intentoDeLogin(a)
	ls := lineas(b)
	if len(ls) != 1 {
		t.Fatalf("un evento = una linea; hay %d: %q", len(ls), ls)
	}
	var reg map[string]any
	if err := json.Unmarshal([]byte(ls[0]), &reg); err != nil {
		t.Fatalf("la linea debia ser JSON valido: %v", err)
	}
	if reg["msg"] != "login_fallido" {
		t.Errorf("msg=%v, se esperaba login_fallido", reg["msg"])
	}
	if !strings.Contains(reg["usuario"].(string), "\n") { // el salto sigue ahi, pero como DATO
		t.Errorf("el valor debia conservar el salto de linea como dato escapado")
	}
	if strings.Contains(ls[0], "\n") {
		t.Errorf("la linea no debe contener un salto real")
	}
}

func TestCWE117_Seguro_AcotaCamposLargos(t *testing.T) {
	a, b := nueva(ModoSeguro)
	cuerpo, _ := json.Marshal(map[string]string{"usuario": strings.Repeat("a", 5000), "contrasena": "no"})
	pedir(a, "POST", "/login", string(cuerpo), "")
	if n := len(b.String()); n > 600 {
		t.Errorf("la linea mide %d bytes; el campo debia acotarse a %d caracteres", n, maxCampoLog)
	}
}

// Tabla pura de acotar.
func TestTabla_Acotar(t *testing.T) {
	for _, c := range []struct {
		in   string
		n    int
		want string
	}{{"hola", 10, "hola"}, {"hola", 4, "hola"}, {"holamundo", 4, "hola..."}, {"añoñoño", 3, "año..."}, {"", 3, ""}} {
		if got := acotar(c.in, c.n); got != c.want {
			t.Errorf("acotar(%q,%d)=%q, se esperaba %q", c.in, c.n, got, c.want)
		}
	}
}

// ---------------------------------------------------------------------------
//  CWE-778 (R): registro insuficiente
// ---------------------------------------------------------------------------

func TestCWE778_Inseguro_NoRegistraNiDenegacionesNiCookiesRechazadas(t *testing.T) {
	a, b := nueva(ModoInseguro)
	real := login(t, a, "ana", "Ana#Segura-2026!")
	b.Reset()                                              // descartamos el login_ok para mirar solo lo que sigue
	pedir(a, "GET", "/admin/calificaciones", "", real)     // 403
	pedir(a, "GET", "/admin/calificaciones", "", "basura") // 401
	pedir(a, "GET", "/admin/calificaciones", "", "")       // 401
	if b.Len() != 0 {
		t.Errorf("CWE-778: no debia quedar rastro de los 3 fallos; quedo: %q", b.String())
	}
}

func TestCWE778_Seguro_RegistraTodoFalloDeAutorizacion(t *testing.T) {
	a, b := nueva(ModoSeguro)
	real := login(t, a, "ana", "Ana#Segura-2026!")
	b.Reset()
	pedir(a, "GET", "/admin/calificaciones", "", real)     // 403 -> acceso_denegado
	pedir(a, "GET", "/admin/calificaciones", "", "basura") // 401 -> sesion_invalida
	pedir(a, "GET", "/admin/calificaciones", "", "")       // 401 -> sesion_ausente
	ls := lineas(b)
	if len(ls) != 3 {
		t.Fatalf("3 fallos = 3 lineas; hay %d: %q", len(ls), ls)
	}
	esperado := []string{"acceso_denegado", "sesion_invalida", "sesion_ausente"}
	for i, e := range esperado {
		var reg map[string]any
		if err := json.Unmarshal([]byte(ls[i]), &reg); err != nil || reg["msg"] != e {
			t.Errorf("linea %d: msg=%v err=%v, se esperaba %s", i, reg["msg"], err, e)
		}
	}
	var primero map[string]any
	json.Unmarshal([]byte(ls[0]), &primero)
	if primero["level"] != "WARN" {
		t.Errorf("una denegacion debe registrarse con nivel WARN: %v", primero["level"])
	}
	if primero["usuario"] != "ana" || primero["ip"] != "192.0.2.10" || primero["ruta"] != "/admin/calificaciones" {
		t.Errorf("el evento debe atribuir QUIEN, DESDE DONDE y QUE: %v", primero)
	}
}

// La combinacion que justifica el "R": T sin R deja al atacante invisible.
func TestCombinacion_T_Y_R_AtaqueInvisibleEnInseguro(t *testing.T) {
	a, b := nueva(ModoInseguro)
	forjada, _ := codificarAbierta(SesionAbierta{Usuario: "ana", Rol: "admin"})
	pedir(a, "GET", "/admin/calificaciones", "", forjada) // la escalada funciona
	// Solo queda la entrada "acceso_admin" de ana: parece uso legitimo.
	if !strings.Contains(b.String(), "acceso_admin usuario=ana") {
		t.Errorf("se esperaba el rastro enganoso 'acceso_admin usuario=ana': %q", b.String())
	}
}

func TestSalud(t *testing.T) {
	for _, m := range []string{ModoInseguro, ModoSeguro} {
		a, _ := nueva(m)
		w := pedir(a, "GET", "/salud", "", "")
		if w.Code != 200 || !strings.Contains(w.Body.String(), `"modo":"`+m+`"`) {
			t.Errorf("salud en %s: %d %s", m, w.Code, w.Body.String())
		}
	}
}
