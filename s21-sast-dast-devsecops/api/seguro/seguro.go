// ============================================================================
//  seguro/seguro.go  ·  Las tres mitigaciones de la S21
//  Seguridad en Desarrollo de Software (DSING007) — Universidad Nueva Galicia
// ----------------------------------------------------------------------------
//  Mismas firmas que el paquete `inseguro`, decisiones opuestas. La tubería de
//  CI debe pasar LIMPIA sobre este paquete.
//
//    CWE-327 -> PBKDF2-HMAC-SHA256 con 210 000 iteraciones y sal por cuenta;
//               SHA-256 para los sellos
//    CWE-330 -> crypto/rand (el generador del sistema operativo)
//    CWE-78  -> lista blanca y nombre armado en Go: no hay intérprete
// ============================================================================

package seguro

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math/big"
	"regexp"
	"time"
)

// Iteraciones de PBKDF2 (recomendación de OWASP para PBKDF2-HMAC-SHA256).
const Iteraciones = 210000

// nombreValido es la lista blanca de etiquetas: letras, dígitos, '-' y '_'.
// Nada de espacios, comillas, ; | & $ ` ni separadores de ruta.
var nombreValido = regexp.MustCompile(`^[A-Za-z0-9_-]{1,40}$`)

// Motor es la implementación robusta. No guarda estado.
type Motor struct{}

// HashClave deriva la clave con PBKDF2-HMAC-SHA256: lento a propósito y
// distinto para cada cuenta gracias a la sal.
func (Motor) HashClave(clave, salHex string) (string, error) {
	sal, err := hex.DecodeString(salHex)
	if err != nil {
		return "", err
	}
	derivada, err := pbkdf2.Key(sha256.New, clave, sal, Iteraciones, 32)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(derivada), nil
}

// NuevaSal devuelve 16 bytes del generador del sistema, en hexadecimal.
func (Motor) NuevaSal() (string, error) {
	bytes := make([]byte, 16)
	if _, err := rand.Read(bytes); err != nil {
		return "", err
	}
	return hex.EncodeToString(bytes), nil
}

// Sello usa SHA-256: sin colisiones prácticas conocidas.
func (Motor) Sello(datos []byte) (string, string) {
	suma := sha256.Sum256(datos)
	return "sha256", hex.EncodeToString(suma[:])
}

// TokenRecuperacion usa crypto/rand y 32 bytes. La semilla se ignora: no hay
// semilla que adivinar.
func (Motor) TokenRecuperacion(_ int64) string {
	bytes := make([]byte, 32)
	if _, err := rand.Read(bytes); err != nil {
		return ""
	}
	return hex.EncodeToString(bytes)
}

// NombreRespaldo valida la etiqueta y arma el nombre en Go. Sin intérprete no
// hay metacaracteres que interpretar: el problema desaparece de raíz.
func (Motor) NombreRespaldo(etiqueta string) (string, string, error) {
	if !nombreValido.MatchString(etiqueta) {
		return "", "", fmt.Errorf("etiqueta inválida: solo letras, dígitos, '-' y '_' (máximo 40)")
	}
	nombre := fmt.Sprintf("respaldo-%s-%s.tar.gz", etiqueta, time.Now().UTC().Format("20060102"))
	return nombre, "(sin intérprete: nombre armado en Go)", nil
}

func (Motor) Algoritmo() string {
	return fmt.Sprintf("pbkdf2-hmac-sha256, %d iteraciones, sal de 16 bytes", Iteraciones)
}

func (Motor) Generador() string { return "crypto/rand" }

func (Motor) Nombre() string { return "seguro" }

// EnteroSeguro es la forma correcta de sacar un entero aleatorio en un rango.
func EnteroSeguro(limite int64) (int64, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(limite))
	if err != nil {
		return 0, err
	}
	return n.Int64(), nil
}
