// =============================================================================
//  cliente.go  ·  El cliente que hace login (papel "lab cliente")
//  aqui vive CWE-295 (y el lado cliente de CWE-319)
// =============================================================================
//
//  Es el programa de la VICTIMA: una app que manda usuario y contrasena a la
//  API. Tiene dos personalidades (-modo):
//
//  inseguro -> acepta http:// y, en https://, NO revisa el certificado
//              (InsecureSkipVerify: true). Es la "solucion" que aparece en
//              foros cuando sale el error "certificate signed by unknown
//              authority": apagar la revision. Eso es CWE-295.
//  seguro   -> solo habla https:// y revisa el certificado contra la CA del
//              laboratorio (ca.pem). Si el certificado no esta firmado por esa
//              CA, o no dice "api", CORTA la conexion antes de mandar nada.
//
//  Opcion -desvio host:puerto: simula que la red ya fue desviada por el
//  atacante. El cliente CREE que habla con la direccion de -url, pero la
//  conexion llega a otro lado (el intermediario).
// =============================================================================

package main

import (
	"bytes"       // para armar el cuerpo JSON
	"context"     // lo pide la funcion de "marcado" (Dial)
	"crypto/tls"  // configuracion TLS del cliente
	"crypto/x509" // la lista de CA de confianza
	"errors"      // errores propios
	"flag"        // leer opciones como -url, -modo
	"fmt"         // imprimir
	"io"          // leer la respuesta
	"net"         // conexiones
	"net/http"    // el cliente web
	"net/url"     // revisar si la URL es http o https
	"os"
	"path/filepath"
	"time"
)

// ejecutarCliente lee las opciones, hace el login e imprime lo que paso.
func ejecutarCliente(args []string, modoEntorno, dir string) error {
	fs := flag.NewFlagSet("cliente", flag.ContinueOnError)
	direccion := fs.String("url", "https://api:8443/login", "a donde hacer login")
	modo := fs.String("modo", modoEntorno, "inseguro | seguro")
	desvio := fs.String("desvio", "", "host:puerto al que el atacante desvio el trafico (simulacion)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	cli, err := nuevoCliente(*modo, filepath.Join(dir, "ca.pem"), *desvio)
	if err != nil {
		return err
	}
	fmt.Printf(">> cliente MODO=%s  ->  POST %s", *modo, *direccion)
	if *desvio != "" {
		fmt.Printf("   (trafico desviado a %s)", *desvio)
	}
	fmt.Println()

	cuerpo := []byte(`{"usuario":"` + usuarioLab + `","contrasena":"` + contrasenaLab + `"}`)
	resp, err := hacerLogin(cli, *modo, *direccion, cuerpo)
	if err != nil {
		fmt.Printf(">> CONEXION RECHAZADA, no se envio nada: %v\n", err)
		return nil // para la demo no es un fallo del programa
	}
	defer resp.Body.Close()

	// Si hubo TLS, mostramos que version y que credencial presento el servidor.
	if resp.TLS != nil {
		c := resp.TLS.PeerCertificates[0]
		fmt.Printf(">> %s · certificado de %q firmado por %q\n",
			tls.VersionName(resp.TLS.Version), c.Subject.CommonName, c.Issuer.CommonName)
	} else {
		fmt.Println(">> SIN TLS: todo viajo en texto claro")
	}
	fmt.Printf(">> HTTP %d\n", resp.StatusCode)
	if loc := resp.Header.Get("Location"); loc != "" {
		fmt.Printf(">> Location: %s\n", loc)
	}
	if h := resp.Header.Get("Strict-Transport-Security"); h != "" {
		fmt.Printf(">> Strict-Transport-Security: %s\n", h)
	}
	datos, _ := io.ReadAll(resp.Body)
	fmt.Printf(">> respuesta: %s\n", bytes.TrimSpace(datos))
	return nil
}

// ErrSoloHTTPS: el cliente seguro se niega a usar http://.
var ErrSoloHTTPS = errors.New("politica del cliente: solo https:// (CWE-319)")

// hacerLogin manda el POST, respetando la politica del modo.
func hacerLogin(cli *http.Client, modo, direccion string, cuerpo []byte) (*http.Response, error) {
	u, err := url.Parse(direccion)
	if err != nil {
		return nil, err
	}
	if modo == "seguro" && u.Scheme != "https" {
		// ================== VERSION SEGURA (mitiga CWE-319) ==================
		// Ni siquiera intentamos: la contrasena jamas sale por http://.
		return nil, ErrSoloHTTPS
	}
	return cli.Post(direccion, "application/json", bytes.NewReader(cuerpo))
}

// nuevoCliente arma el cliente HTTP con la configuracion TLS del modo.
func nuevoCliente(modo, rutaCA, desvio string) (*http.Client, error) {
	cfg := &tls.Config{}
	if modo == "seguro" {
		// ================== VERSION SEGURA (mitiga CWE-295) ==================
		// Confiamos SOLO en la CA del laboratorio. Go revisa automaticamente:
		//   1) que el certificado este firmado por una CA de esta lista,
		//   2) que diga el nombre al que nos conectamos ("api"),
		//   3) que no este vencido.
		// Si falla cualquiera, la conexion se corta ANTES de enviar datos.
		pem, err := os.ReadFile(rutaCA)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("ca.pem invalido")
		}
		cfg.RootCAs = pool
		cfg.MinVersion = tls.VersionTLS12
	} else {
		// ================== VERSION INSEGURA (CWE-295) ==================
		// "Desactiva la verificacion y ya funciona". Con esto el cliente acepta
		// CUALQUIER certificado, incluido el del impostor. El cifrado sigue
		// ahi, pero cifra... hacia el atacante.
		cfg.InsecureSkipVerify = true
	}

	transporte := &http.Transport{TLSClientConfig: cfg}
	if desvio != "" {
		// Simulacion del desvio de red: sin importar a que host apunte la
		// URL, la conexion TCP se hace contra 'desvio'. El nombre que se
		// verifica en el certificado sigue siendo el de la URL ("api").
		transporte.DialContext = func(ctx context.Context, red, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, red, desvio)
		}
	}
	return &http.Client{
		Transport: transporte,
		Timeout:   10 * time.Second,
		// No seguimos redirecciones automaticamente: queremos VER el 308.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, nil
}
