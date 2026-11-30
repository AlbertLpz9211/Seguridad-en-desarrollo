// =============================================================================
//  certs.go  ·  Fabrica los certificados del laboratorio (papel "lab certs")
// =============================================================================
//
//  QUE ES UN CERTIFICADO, EN SIMPLE
//  --------------------------------
//  Es una "credencial" digital del servidor: dice "yo soy api" y trae una
//  llave PUBLICA. Para que creas lo que dice, la credencial viene FIRMADA por
//  una Autoridad Certificadora (CA) en la que tu ya confias (como una INE
//  firmada por el INE). Tu sistema operativo trae una lista de CA de confianza.
//
//  En el laboratorio fabricamos TRES cosas:
//    ca.pem                    -> nuestra CA "oficial" del laboratorio.
//    api.pem + api-key.pem     -> la credencial LEGITIMA de la API, firmada
//                                 por nuestra CA.
//    impostor.pem + ...key.pem -> una credencial FALSA que TAMBIEN dice
//                                 "yo soy api", pero firmada por el propio
//                                 impostor (nadie de confianza la respalda).
//
//  A simple vista las dos credenciales dicen lo mismo ("soy api"). La unica
//  diferencia es QUIEN las firmo. Revisar eso es exactamente lo que
//  InsecureSkipVerify apaga (CWE-295).
// =============================================================================

package main

import (
	"crypto/ecdsa"    // llaves de curva eliptica (pequenas y rapidas)
	"crypto/elliptic" // la curva P-256
	"crypto/rand"     // azar seguro para llaves y numeros de serie
	"crypto/x509"     // el formato estandar de los certificados
	"crypto/x509/pkix"
	"encoding/pem" // el formato de texto "-----BEGIN CERTIFICATE-----"
	"math/big"     // numeros grandes (numero de serie)
	"net"          // para escribir la IP 127.0.0.1 dentro del certificado
	"os"           // para crear carpetas y archivos
	"path/filepath"
	"time" // fechas de validez
)

// nombresDelServidor: los nombres para los que vale la credencial. El cliente
// compara el nombre al que se conecto ("api") con esta lista.
var nombresDelServidor = []string{"api", "localhost"}

// generarCertificados fabrica los tres juegos de archivos en la carpeta 'dir'.
func generarCertificados(dir string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil { // crea la carpeta si no existe
		return err
	}

	// ---- 1) La CA legitima del laboratorio -----------------------------------
	caLlave, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	caPlantilla := &x509.Certificate{
		SerialNumber:          serieAleatoria(),
		Subject:               pkix.Name{CommonName: "CA del Laboratorio S17 (UNG)"},
		NotBefore:             time.Now().Add(-time.Hour),          // valida desde hace 1 h
		NotAfter:              time.Now().Add(30 * 24 * time.Hour), // hasta dentro de 30 dias
		IsCA:                  true,                                // ES una autoridad: puede firmar otros
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
	}
	// La CA se firma a si misma (es la "raiz" de la confianza).
	caDER, err := x509.CreateCertificate(rand.Reader, caPlantilla, caPlantilla, &caLlave.PublicKey, caLlave)
	if err != nil {
		return err
	}
	caCert, _ := x509.ParseCertificate(caDER)
	if err := escribirPEM(filepath.Join(dir, "ca.pem"), "CERTIFICATE", caDER); err != nil {
		return err
	}

	// ---- 2) La credencial LEGITIMA de la API, firmada por la CA --------------
	if err := hojaFirmada(dir, "api", "api", caCert, caLlave); err != nil {
		return err
	}

	// ---- 3) La credencial FALSA del impostor ---------------------------------
	// Dice "soy api" igual que la legitima, pero se firma a SI MISMA: no hay
	// ninguna CA de confianza que la respalde.
	impLlave, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	impPlantilla := plantillaHoja("api")
	impPlantilla.Issuer = pkix.Name{CommonName: "api"}
	impDER, err := x509.CreateCertificate(rand.Reader, impPlantilla, impPlantilla, &impLlave.PublicKey, impLlave)
	if err != nil {
		return err
	}
	if err := escribirPEM(filepath.Join(dir, "impostor.pem"), "CERTIFICATE", impDER); err != nil {
		return err
	}
	return escribirLlave(filepath.Join(dir, "impostor-key.pem"), impLlave)
}

// plantillaHoja arma la "plantilla" de una credencial de servidor.
func plantillaHoja(nombre string) *x509.Certificate {
	return &x509.Certificate{
		SerialNumber: serieAleatoria(),
		Subject:      pkix.Name{CommonName: nombre},
		DNSNames:     nombresDelServidor,                 // nombres validos
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")}, // y esta IP
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(30 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, // sirve para servidores
	}
}

// hojaFirmada crea una credencial de servidor firmada por la CA dada.
func hojaFirmada(dir, archivo, nombre string, ca *x509.Certificate, caLlave *ecdsa.PrivateKey) error {
	llave, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	der, err := x509.CreateCertificate(rand.Reader, plantillaHoja(nombre), ca, &llave.PublicKey, caLlave)
	if err != nil {
		return err
	}
	if err := escribirPEM(filepath.Join(dir, archivo+".pem"), "CERTIFICATE", der); err != nil {
		return err
	}
	return escribirLlave(filepath.Join(dir, archivo+"-key.pem"), llave)
}

// escribirLlave guarda una llave privada en formato PEM.
func escribirLlave(ruta string, llave *ecdsa.PrivateKey) error {
	der, err := x509.MarshalECPrivateKey(llave)
	if err != nil {
		return err
	}
	return escribirPEM(ruta, "EC PRIVATE KEY", der)
}

// escribirPEM convierte bytes binarios (DER) al formato de texto PEM.
// Permisos 0644 para que el usuario sin privilegios del contenedor pueda
// leerlos. En produccion, una llave privada va con 0600 o en un gestor (S10).
func escribirPEM(ruta, tipo string, der []byte) error {
	return os.WriteFile(ruta, pem.EncodeToMemory(&pem.Block{Type: tipo, Bytes: der}), 0o644)
}

// serieAleatoria: cada certificado lleva un numero de serie unico y al azar.
func serieAleatoria() *big.Int {
	n, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	return n
}
