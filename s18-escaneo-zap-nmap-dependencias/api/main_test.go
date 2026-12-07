// =============================================================================
//  main_test.go  ·  Pruebas del laboratorio S18 (go test ./...)
//  Usan httptest: levantan la API EN MEMORIA, sin red y sin Docker.
//  Cada CWE se prueba en pareja: el fallo EXISTE en inseguro y DESAPARECE en seguro.
// =============================================================================

package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"testing"
)

// pedir hace una peticion a la API del modo indicado y devuelve la respuesta.
func pedir(t *testing.T, modo, metodo, ruta, cuerpo string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(metodo, ruta, strings.NewReader(cuerpo))
	rec := httptest.NewRecorder()
	rutas(modo).ServeHTTP(rec, req)
	return rec
}

// bomba arma un YAML de "alias anidados" (la "bomba de miles de millones de risas"):
// pesa menos de 1 KiB pero, expandido, tiene 9^(n-1) elementos.
func bomba(n int) string {
	var b strings.Builder
	b.WriteString("a: &a [x,x,x,x,x,x,x,x,x]\n")
	prev := "a"
	for i := 1; i < n; i++ {
		cur := string(rune('a' + i))
		refs := strings.TrimSuffix(strings.Repeat("*"+prev+",", 9), ",")
		fmt.Fprintf(&b, "%s: &%s [%s]\n", cur, cur, refs)
		prev = cur
	}
	return b.String()
}

// ---- Salud y funcionamiento normal ------------------------------------------

func TestSalud_EnLosDosModos(t *testing.T) {
	for _, modo := range []string{"inseguro", "seguro"} {
		rec := pedir(t, modo, "GET", "/salud", "")
		if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"modo":"`+modo+`"`) {
			t.Errorf("modo %s: codigo %d, cuerpo %q", modo, rec.Code, rec.Body.String())
		}
	}
}

func TestAlumno_ValidoYNoExistente(t *testing.T) {
	for _, modo := range []string{"inseguro", "seguro"} {
		rec := pedir(t, modo, "GET", "/alumnos/1", "")
		var a alumno
		if err := json.Unmarshal(rec.Body.Bytes(), &a); err != nil || rec.Code != 200 || a.Nombre != "Ana Torres" || a.Promedio != 9.4 {
			t.Errorf("modo %s: alumno 1 mal: %d %q", modo, rec.Code, rec.Body.String())
		}
		if rec := pedir(t, modo, "GET", "/alumnos/99", ""); rec.Code != 404 {
			t.Errorf("modo %s: alumno 99 debia dar 404 y dio %d", modo, rec.Code)
		}
	}
}

func TestImportar_YAMLNormalFuncionaEnLosDosModos(t *testing.T) {
	for _, modo := range []string{"inseguro", "seguro"} {
		rec := pedir(t, modo, "POST", "/importar", "ana: 9.4\nbruno: 8.1\n")
		if rec.Code != 200 || strings.TrimSpace(rec.Body.String()) != `{"claves":2}` {
			t.Errorf("modo %s: %d %q", modo, rec.Code, rec.Body.String())
		}
	}
}

func TestImportar_CuerpoMayorA64KiBDa413(t *testing.T) {
	rec := pedir(t, "seguro", "POST", "/importar", strings.Repeat("a: 1\n", 20000))
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("esperaba 413 y dio %d", rec.Code)
	}
}

func TestInicio_EsHTMLEnLosDosModos(t *testing.T) {
	for _, modo := range []string{"inseguro", "seguro"} {
		rec := pedir(t, modo, "GET", "/", "")
		if rec.Code != 200 || !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/html") || !strings.Contains(rec.Body.String(), "<h1>") {
			t.Errorf("modo %s: %d %q", modo, rec.Code, rec.Header().Get("Content-Type"))
		}
	}
	// Las demas rutas no caen en la pagina de inicio.
	if rec := pedir(t, "seguro", "GET", "/no-existe", ""); rec.Code != 404 {
		t.Errorf("/no-existe debia dar 404 y dio %d", rec.Code)
	}
}

func TestCWE16_Seguro_LaPaginaHTMLTambienLlevaLasCabeceras(t *testing.T) {
	h := pedir(t, "seguro", "GET", "/", "").Header()
	if h.Get("Content-Security-Policy") == "" || h.Get("X-Frame-Options") != "DENY" {
		t.Errorf("la pagina HTML necesita CSP y X-Frame-Options: %v", h)
	}
}

// ---- CWE-16: configuracion ----------------------------------------------------

func TestCWE16_Inseguro_SinCabecerasDeSeguridadYServerVerboso(t *testing.T) {
	h := pedir(t, "inseguro", "GET", "/salud", "").Header()
	for _, nombre := range []string{"Content-Security-Policy", "X-Content-Type-Options", "X-Frame-Options", "Referrer-Policy", "Cache-Control"} {
		if h.Get(nombre) != "" {
			t.Errorf("en inseguro NO debia existir %s y vale %q", nombre, h.Get(nombre))
		}
	}
	if !strings.Contains(h.Get("Server"), "go1.26") || h.Get("X-Powered-By") == "" {
		t.Errorf("en inseguro Server y X-Powered-By deben regalar la version: Server=%q", h.Get("Server"))
	}
}

func TestCWE16_Seguro_TieneLasCabecerasYNoRevelaLaVersion(t *testing.T) {
	h := pedir(t, "seguro", "GET", "/salud", "").Header()
	esperadas := map[string]string{
		"Content-Security-Policy":      "default-src 'none'; frame-ancestors 'none'; form-action 'none'; base-uri 'none'",
		"X-Content-Type-Options":       "nosniff",
		"X-Frame-Options":              "DENY",
		"Referrer-Policy":              "no-referrer",
		"Cache-Control":                "no-store",
		"Cross-Origin-Resource-Policy": "same-origin",
		"Cross-Origin-Opener-Policy":   "same-origin",
		"Cross-Origin-Embedder-Policy": "require-corp",
	}
	for nombre, valor := range esperadas {
		if h.Get(nombre) != valor {
			t.Errorf("%s: esperaba %q y llego %q", nombre, valor, h.Get(nombre))
		}
	}
	if h.Get("Server") != "" || h.Get("X-Powered-By") != "" {
		t.Errorf("en seguro no debe haber Server ni X-Powered-By: %q / %q", h.Get("Server"), h.Get("X-Powered-By"))
	}
}

func TestCWE16_PanelDeDepuracion_SoloEscuchaEnLoopbackEnSeguro(t *testing.T) {
	casos := []struct{ modo, esperada string }{
		{"inseguro", ":9090"},
		{"seguro", "127.0.0.1:9090"},
	}
	for _, c := range casos {
		if got := direccionPanel(c.modo); got != c.esperada {
			t.Errorf("modo %s: esperaba %q y dio %q", c.modo, c.esperada, got)
		}
	}
}

// ---- CWE-209: mensajes de error -------------------------------------------------

func TestCWE209_Inseguro_FiltraConsultaConexionYTraza(t *testing.T) {
	rec := pedir(t, "inseguro", "GET", "/alumnos/abc", "")
	cuerpo := rec.Body.String()
	if rec.Code != 500 {
		t.Errorf("esperaba 500 y dio %d", rec.Code)
	}
	for _, fuga := range []string{
		"strconv.Atoi: parsing",                // el texto del error interno
		"SELECT id, nombre, promedio FROM",     // la consulta SQL
		"postgres://app_escuela:Cl4ve-BD-Lab@", // la cadena de conexion con la clave
		"goroutine",                            // la traza de la pila
	} {
		if !strings.Contains(cuerpo, fuga) {
			t.Errorf("en inseguro debia filtrarse %q", fuga)
		}
	}
}

func TestCWE209_Seguro_MensajeGenericoConIncidente(t *testing.T) {
	entradas := []string{"abc", "1'%20OR%20'1'='1", "%00", "9999999999999999999999"}
	patronIncidente := regexp.MustCompile(`^[0-9a-f]{8}$`)
	for _, id := range entradas {
		rec := pedir(t, "seguro", "GET", "/alumnos/"+id, "")
		if rec.Code != 400 {
			t.Errorf("id %q: esperaba 400 y dio %d", id, rec.Code)
		}
		var r map[string]string
		if err := json.Unmarshal(rec.Body.Bytes(), &r); err != nil {
			t.Fatalf("id %q: JSON invalido: %v", id, err)
		}
		if r["error"] != "solicitud invalida" || !patronIncidente.MatchString(r["incidente"]) {
			t.Errorf("id %q: respuesta inesperada %v", id, r)
		}
		for _, fuga := range []string{"strconv", "SELECT", "postgres://", "Cl4ve", "goroutine", "main.go", "Internal Server Error"} {
			if strings.Contains(rec.Body.String(), fuga) {
				t.Errorf("id %q: en seguro NO debe filtrarse %q", id, fuga)
			}
		}
	}
}

func TestCWE209_Seguro_CadaIncidenteEsDistinto(t *testing.T) {
	vistos := map[string]bool{}
	for i := 0; i < 20; i++ {
		var r map[string]string
		_ = json.Unmarshal(pedir(t, "seguro", "GET", "/alumnos/x", "").Body.Bytes(), &r)
		if vistos[r["incidente"]] {
			t.Fatalf("incidente repetido: %s", r["incidente"])
		}
		vistos[r["incidente"]] = true
	}
}

// ---- CWE-1395: dependencia vulnerable ---------------------------------------------

// versionDeYAML lee go.mod y devuelve la version de gopkg.in/yaml.v2 que fija ESTA
// construccion (la inseguro trae api/go.mod; la segura, api/deps-seguro/go.mod).
func versionDeYAML(t *testing.T) string {
	t.Helper()
	datos, err := os.ReadFile("go.mod")
	if err != nil {
		t.Fatal(err)
	}
	for _, linea := range strings.Split(string(datos), "\n") {
		if campos := strings.Fields(linea); len(campos) >= 3 && campos[1] == "gopkg.in/yaml.v2" {
			return campos[2]
		}
		if campos := strings.Fields(linea); len(campos) == 2 && campos[0] == "gopkg.in/yaml.v2" {
			return campos[1]
		}
	}
	t.Fatal("go.mod no declara gopkg.in/yaml.v2")
	return ""
}

// Esta prueba mide el COMPORTAMIENTO REAL de la biblioteca instalada:
//
//	v2.2.2 (vulnerable)  expande la bomba de alias entera y la acepta;
//	v2.4.0 (corregida)   la rechaza: "document contains excessive aliasing".
func TestCWE1395_ElComportamientoDependeDeLaVersionDeLaBiblioteca(t *testing.T) {
	version := versionDeYAML(t)
	rec := pedir(t, "inseguro", "POST", "/importar", bomba(6)) // 9^5 = 59 049 elementos
	switch version {
	case "v2.2.2":
		if rec.Code != 200 {
			t.Errorf("con %s (vulnerable) la bomba debia aceptarse y dio %d: %s", version, rec.Code, rec.Body.String())
		}
	case "v2.4.0":
		if rec.Code != 400 || !strings.Contains(rec.Body.String(), "excessive aliasing") {
			t.Errorf("con %s (corregida) la bomba debia rechazarse y dio %d: %s", version, rec.Code, rec.Body.String())
		}
	default:
		t.Skipf("version %s sin expectativa registrada", version)
	}
}

// En modo seguro el rechazo, sea cual sea la biblioteca, no filtra el detalle interno.
func TestCWE1395_Seguro_RechazoSinDetalleInterno(t *testing.T) {
	rec := pedir(t, "seguro", "POST", "/importar", "a: [b: c")
	if rec.Code != 400 || strings.TrimSpace(rec.Body.String()) != `{"error":"yaml invalido"}` {
		t.Errorf("esperaba 400 generico y dio %d %q", rec.Code, rec.Body.String())
	}
	rec = pedir(t, "inseguro", "POST", "/importar", "a: [b: c")
	if rec.Code != 400 || !strings.Contains(rec.Body.String(), "yaml:") {
		t.Errorf("en inseguro el error de la biblioteca si se devuelve: %d %q", rec.Code, rec.Body.String())
	}
}
