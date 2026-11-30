// =============================================================================
//  main_test.go  ·  Pruebas del laboratorio S17 (go test ./...)
//  Cada prueba fabrica sus propios certificados en una carpeta temporal y
//  levanta servidores EN MEMORIA (httptest) sobre 127.0.0.1. No usa Docker.
// =============================================================================

package main

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

const cuerpoLogin = `{"usuario":"ana","contrasena":"Ana#Segura-2026!"}`

// certsDePrueba fabrica CA, credencial legitima e impostora en una carpeta temporal.
func certsDePrueba(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := generarCertificados(dir); err != nil {
		t.Fatal(err)
	}
	return dir
}

// servidorTLS levanta la API sobre TLS con la credencial indicada ("api" o "impostor").
func servidorTLS(t *testing.T, dir, credencial, modo string) *httptest.Server {
	t.Helper()
	cert, err := tls.LoadX509KeyPair(filepath.Join(dir, credencial+".pem"), filepath.Join(dir, credencial+"-key.pem"))
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(rutasAPI(modo))
	srv.TLS = configTLSServidor(cert)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

// loginContra hace el login como si la URL fuera https://api:8443, pero
// desviando la conexion al servidor de prueba (igual que -desvio).
func loginContra(t *testing.T, dir, modo string, srv *httptest.Server) (*http.Response, error) {
	t.Helper()
	cli, err := nuevoCliente(modo, filepath.Join(dir, "ca.pem"), strings.TrimPrefix(srv.URL, "https://"))
	if err != nil {
		t.Fatal(err)
	}
	return hacerLogin(cli, modo, "https://api:8443/login", []byte(cuerpoLogin))
}

// --- CWE-295 -----------------------------------------------------------------

func TestCWE295_Inseguro_AceptaAlImpostor(t *testing.T) {
	dir := certsDePrueba(t)
	impostor := servidorTLS(t, dir, "impostor", "inseguro")
	resp, err := loginContra(t, dir, "inseguro", impostor)
	if err != nil {
		t.Fatalf("el cliente inseguro deberia aceptar al impostor, pero fallo: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("codigo %d, se esperaba 200 (la contrasena llego al impostor)", resp.StatusCode)
	}
}

func TestCWE295_Seguro_RechazaAlImpostor(t *testing.T) {
	dir := certsDePrueba(t)
	impostor := servidorTLS(t, dir, "impostor", "inseguro")
	_, err := loginContra(t, dir, "seguro", impostor)
	var noConfiable x509.UnknownAuthorityError
	if !errors.As(err, &noConfiable) {
		t.Fatalf("se esperaba 'certificate signed by unknown authority', se obtuvo: %v", err)
	}
}

func TestCWE295_Seguro_AceptaAlServidorLegitimo(t *testing.T) {
	dir := certsDePrueba(t)
	api := servidorTLS(t, dir, "api", "seguro")
	resp, err := loginContra(t, dir, "seguro", api)
	if err != nil {
		t.Fatalf("el cliente seguro debe aceptar a la API legitima: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.TLS == nil {
		t.Fatalf("codigo %d, TLS %v; se esperaba 200 por TLS", resp.StatusCode, resp.TLS != nil)
	}
}

// --- CWE-319 -----------------------------------------------------------------

func TestCWE319_Inseguro_LoginFuncionaPorHTTP(t *testing.T) {
	srv := httptest.NewServer(rutasAPI("inseguro")) // HTTP plano
	defer srv.Close()
	resp, err := http.Post(srv.URL+"/login", "application/json", strings.NewReader(cuerpoLogin))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.TLS != nil {
		t.Fatalf("se esperaba 200 SIN TLS (contrasena en claro); codigo %d", resp.StatusCode)
	}
}

func TestCWE319_Seguro_ClienteSeNiegaAUsarHTTP(t *testing.T) {
	dir := certsDePrueba(t)
	cli, _ := nuevoCliente("seguro", filepath.Join(dir, "ca.pem"), "")
	if _, err := hacerLogin(cli, "seguro", "http://api:8080/login", []byte(cuerpoLogin)); !errors.Is(err, ErrSoloHTTPS) {
		t.Fatalf("se esperaba ErrSoloHTTPS, se obtuvo %v", err)
	}
}

func TestCWE319_Seguro_HTTPRedirigeConCodigo308(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "http://api:8080/login", strings.NewReader(cuerpoLogin))
	rec := httptest.NewRecorder()
	redirigirAHTTPS(rec, req)
	if rec.Code != http.StatusPermanentRedirect || rec.Header().Get("Location") != "https://api:8443/login" {
		t.Fatalf("codigo %d Location %q; se esperaba 308 a https://api:8443/login", rec.Code, rec.Header().Get("Location"))
	}
}

func TestHSTS_SoloEnModoSeguro(t *testing.T) {
	for modo, quiere := range map[string]bool{"seguro": true, "inseguro": false} {
		rec := httptest.NewRecorder()
		rutasAPI(modo).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/salud", nil))
		tiene := strings.Contains(rec.Header().Get("Strict-Transport-Security"), "max-age=63072000")
		if tiene != quiere {
			t.Fatalf("modo %s: HSTS presente=%v, se esperaba %v", modo, tiene, quiere)
		}
	}
}

func TestTLS_ServidorRechazaTLS11(t *testing.T) {
	dir := certsDePrueba(t)
	api := servidorTLS(t, dir, "api", "seguro")
	viejo := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
		InsecureSkipVerify: true, MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS11,
	}}}
	if _, err := viejo.Get(api.URL + "/salud"); err == nil {
		t.Fatal("un cliente que solo habla TLS 1.1 deberia ser rechazado")
	}
}
