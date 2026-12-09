package main

import (
	"io"
	"log"
)

// salidaRegistro desvia la bitacora a w y devuelve la anterior, para que las
// pruebas puedan leer lo que se registro. Vive en su propio archivo para no
// mezclarlo con la logica del servicio.
func salidaRegistro(w io.Writer) io.Writer {
	anterior := log.Writer()
	log.SetOutput(w)
	return anterior
}

func restaurarRegistro(anterior io.Writer) {
	log.SetOutput(anterior)
}
