// go.mod — la "lista del super" del programa: que librerias usa y en que version.
// En go.mod, // es comentario.

module escuela/api // nombre interno del proyecto (modulo)

go 1.26.0 // version minima de Go requerida

// Las TRES librerias que pedimos a proposito, fijadas a una version exacta
// (buena practica: todos compilan exactamente lo mismo).
require (
	github.com/golang-jwt/jwt/v5 v5.3.1 // crear y revisar pases JWT
	golang.org/x/crypto v0.59.0         // bcrypt: hash de contrasenas
	golang.org/x/time v0.16.0           // rate: limitador de intentos
)
