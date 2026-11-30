// =============================================================================
//  main.go  ·  Laboratorio S17: TLS, certificados y HSTS (CWE-319 y CWE-295)
//  Seguridad en Desarrollo de Software (DSING007) — Universidad Nueva Galicia
// =============================================================================
//
//  QUE HACE ESTE PROGRAMA
//  ----------------------
//  Es UN solo programa con CUATRO "papeles". El papel se elige con la primera
//  palabra al ejecutarlo:
//      lab certs          -> fabrica los certificados del laboratorio
//                            (una CA legitima, el certificado de la API y el
//                            certificado FALSO del impostor).
//      lab api            -> la API: POST /login por HTTP (puerto 8080) y por
//                            HTTPS (puerto 8443).
//      lab intermediario  -> el ATACANTE que se mete en medio de la red
//                            ("man in the middle") y escribe en su bitacora
//                            todo lo que logra leer.
//      lab cliente        -> el programa que hace login contra la API (como
//                            haria una app movil o un microservicio).
//
//  LA LECCION DEL DIA: DOS DEBILIDADES (CWE)
//  -----------------------------------------
//  CWE-319  Cleartext Transmission of Sensitive Information
//           Mandar la contrasena por HTTP (sin TLS): cualquiera en medio la lee.
//  CWE-295  Improper Certificate Validation
//           Usar HTTPS pero con el cliente configurado para NO revisar el
//           certificado (InsecureSkipVerify: true): el impostor presenta un
//           certificado falso, el cliente lo acepta y el cifrado no sirve.
//
//  El papel 'api' tiene dos personalidades (MODO=inseguro | seguro) y el papel
//  'cliente' tambien (-modo inseguro | seguro). Compararlas es el objetivo.
//
//  AVISO ETICO-LEGAL
//  -----------------
//  Interceptar comunicaciones ajenas es delito federal (Codigo Penal Federal,
//  arts. 211 bis 1 a 211 bis 7; y la intervencion de comunicaciones privadas
//  esta protegida por el art. 16 constitucional). Todo ocurre DENTRO de la red
//  privada de Docker, en tu maquina. Uso academico.
// =============================================================================

// 'package main' declara que este archivo forma un PROGRAMA EJECUTABLE.
package main

import (
	"fmt"     // para imprimir texto con formato
	"log"     // para mensajes en la consola
	"os"      // para leer los argumentos y las variables de entorno
	"strings" // para limpiar texto
)

// main() es la PUERTA DE ENTRADA: mira la primera palabra y elige el papel.
func main() {
	// os.Args es la lista de palabras con que se ejecuto el programa:
	// os.Args[0] = "lab", os.Args[1] = "api" (por ejemplo).
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "uso: lab certs|api|intermediario|cliente [opciones]")
		os.Exit(2)
	}
	// MODO viene del entorno (lo pone docker-compose); por defecto "inseguro".
	modo := strings.ToLower(strings.TrimSpace(os.Getenv("MODO")))
	if modo != "seguro" {
		modo = "inseguro"
	}
	// Carpeta donde viven los certificados (dentro de la imagen: /certs).
	dir := os.Getenv("CERTS_DIR")
	if dir == "" {
		dir = "/certs"
	}

	var err error
	switch os.Args[1] { // 'switch' = elegir uno entre varios caminos
	case "certs":
		err = generarCertificados(dir)
	case "api":
		err = ejecutarAPI(modo, dir)
	case "intermediario":
		err = ejecutarIntermediario(dir)
	case "cliente":
		err = ejecutarCliente(os.Args[2:], modo, dir)
	default:
		err = fmt.Errorf("papel desconocido: %q", os.Args[1])
	}
	if err != nil {
		log.Fatal(err) // imprime el error y termina con codigo 1
	}
}
