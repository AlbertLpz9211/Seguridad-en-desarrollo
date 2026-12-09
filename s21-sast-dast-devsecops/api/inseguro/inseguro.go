// ============================================================================
//  inseguro/inseguro.go  ·  Las tres debilidades de la S21, aisladas
//  Seguridad en Desarrollo de Software (DSING007) — Universidad Nueva Galicia
// ----------------------------------------------------------------------------
//  Este paquete existe para que los analizadores lo marquen. Está separado del
//  paquete `seguro` a propósito: así la tubería de CI puede fallar sobre ESTE
//  paquete y pasar limpia sobre el otro, con el mismo comando.
//
//    CWE-327  MD5 (G401/G501) y SHA-1 (G505)
//    CWE-330  math/rand (G404)
//    CWE-78   sh -c con texto del usuario (G204)
//
//  USO DIDÁCTICO. Nada de aquí se copia a producción.
// ============================================================================

package inseguro

import (
	"crypto/md5"
	"crypto/sha1"
	"encoding/hex"
	"fmt"
	"math/rand"
	"os/exec"
	"strings"
)

// Motor es la implementación débil. No guarda estado.
type Motor struct{}

// HashClave: MD5 de una pasada y SIN sal.
//
// MD5 es rapidísimo (una GPU calcula miles de millones por segundo), así que
// un diccionario lo revienta; y sin sal, dos cuentas con la misma clave
// quedan con el mismo resumen. El parámetro `sal` se ignora: está solo para
// cumplir la misma firma que el motor seguro.
func (Motor) HashClave(clave, _ string) (string, error) {
	suma := md5.Sum([]byte(clave))
	return hex.EncodeToString(suma[:]), nil
}

// NuevaSal no genera nada: este motor no usa sal.
func (Motor) NuevaSal() (string, error) {
	return "", nil
}

// Sello: SHA-1.
//
// Roto para colisiones desde 2017 (SHAttered): se pueden fabricar dos
// documentos distintos con el MISMO sello, así que el sello deja de probar
// que el documento no fue alterado.
func (Motor) Sello(datos []byte) (string, string) {
	suma := sha1.Sum(datos)
	return "sha1", hex.EncodeToString(suma[:])
}

// TokenRecuperacion: math/rand sembrado con la hora.
//
// math/rand es un generador PSEUDOaleatorio para simulaciones. Conocida la
// semilla, la secuencia entera es reproducible; y la semilla es la hora en
// segundos, que cualquiera acota. El espacio real no es 1 000 000: es el
// número de segundos de la ventana.
func (Motor) TokenRecuperacion(semilla int64) string {
	fuente := rand.New(rand.NewSource(semilla))
	return fmt.Sprintf("%06d", fuente.Intn(1000000))
}

// OrdenRespaldo arma, COMO TEXTO, la orden que se entrega a `sh -c`.
//
// Está separada a propósito y es pura: las pruebas comprueban con ella que la
// etiqueta del usuario entra sin neutralizar, sin ejecutar nada.
func OrdenRespaldo(etiqueta string) string {
	return "echo respaldo-" + etiqueta + "-$(date +%Y%m%d).tar.gz"
}

// NombreRespaldo entrega la orden a un intérprete.
//
// Ese es el defecto: `sh` lee ; | & $ ` y los saltos de línea como SINTAXIS,
// de modo que la etiqueta deja de ser un dato y pasa a ser parte del comando.
// No hay validación ni comillas que lo eviten de forma fiable.
func (Motor) NombreRespaldo(etiqueta string) (string, string, error) {
	orden := OrdenRespaldo(etiqueta)
	salida, err := exec.Command("sh", "-c", orden).Output()
	if err != nil {
		return "", orden, err
	}
	return strings.TrimSpace(string(salida)), orden, nil
}

func (Motor) Algoritmo() string { return "md5 sin sal" }

func (Motor) Generador() string { return "math/rand (semilla = hora)" }

func (Motor) Nombre() string { return "inseguro" }
