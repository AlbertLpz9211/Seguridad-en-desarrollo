# S18 · Laboratorio: escaneo de vulnerabilidades (CWE-1395, CWE-16 y CWE-209)

**Universidad Nueva Galicia** · Seguridad en Desarrollo de Software · DSING007 · Grupo IDSE4A · Aula 21
Docente: Mtro. Alberto López García
Sesión 18 · **2 horas** (lunes 30 de noviembre de 2026, 13:00–15:00)
Tema oficial: **5.1 Escaneo de vulnerabilidades: OWASP ZAP, Nmap y análisis de dependencias de terceros.**
Evidencia: *Reporte de ejecución de herramientas con las vulnerabilidades identificadas y priorizadas.* · Criterio: **BC-5** (herramientas automatizadas de seguridad).

Es un laboratorio de pruebas (sandbox) con **una API objetivo y tres herramientas de escaneo**, cada una en su contenedor:
- **`api`** (el objetivo): una API de alumnos en Go, en `inseguro` o `seguro`. Se publica **solo** en `127.0.0.1:8089`.
- **`nmap`**: descubre **qué está expuesto** (puertos y servicios). Hallazgo: CWE-16.
- **`zap`** (OWASP ZAP, imagen oficial): analiza la API como un navegador y encuentra **cabeceras faltantes** (CWE-16) y **errores verbosos** (CWE-209).
- **`sca`** (`govulncheck` y `osv-scanner`): revisa las **dependencias de terceros** (CWE-1395).

Las herramientas viven en una red de Docker **privada y sin salida a Internet** (`internal: true`): solo ven a la API. Así el escaneo no puede salirse del laboratorio **ni siquiera por error**, y todo funciona en un aula sin red una vez montadas las imágenes.

| Pieza | `inseguro` | `seguro` |
| --- | --- | --- |
| **Cabeceras de la API** | Ninguna de protección; `Server` y `X-Powered-By` regalan nombre y versión | 9 cabeceras de protección (CSP, `nosniff`, `X-Frame-Options`...); sin `Server` ni `X-Powered-By` |
| **Errores** (`/alumnos/abc`) | `500` con la consulta SQL, la cadena de conexión **con clave** y la traza de la pila | `400` genérico con un `incidente` al azar; el detalle queda solo en la bitácora |
| **Panel de depuración** (`pprof`, puerto 9090) | Escucha en **todas** las interfaces: alcanzable desde la red | Escucha solo en `127.0.0.1` **dentro** del contenedor: nadie más lo ve |
| **Dependencia** (`gopkg.in/yaml.v2`) | **v2.2.2** (3 avisos reales, uno de ellos alcanzable) | **v2.4.0** (sin avisos) |
| **Debilidad** | **CWE-16**, **CWE-209** y **CWE-1395** | Mitigadas |

> ⚠️ **Recuadro legal y ético (leer en voz alta).** Escanear o probar sistemas ajenos sin autorización es delito (Código Penal Federal, arts. 211 bis 1 a 211 bis 7: acceso ilícito a sistemas y equipos de informática). Un escaneo "inocente" de puertos también deja huella y puede ser un delito si no hay permiso. Aquí **todo el escaneo va contra el contenedor del propio laboratorio**: `127.0.0.1:8089` o, desde las herramientas, el nombre `api` dentro de la red privada de Docker. Ningún script de esta carpeta acepta otro destino. **Sin autorización escrita del dueño del sistema, no se escanea.** Esta regla es el marco ético del curso y se retoma en S19 (alcance y autorización formal).

> ✅ **Verificado** el 7 de diciembre de 2026 (fecha de la máquina) en macOS arm64 con Go 1.26.5 (anfitrión), imagen `golang:1.26` (**go1.26.11**), Docker 29.6.2, Nmap 7.95, OWASP ZAP 2.17.1, `govulncheck` v1.10.0 y `osv-scanner` 2.5.1. `gofmt -l *.go`: **vacío**. `go vet ./...`: **limpio**. `go test`: **14/14 PASS** en el anfitrión y de nuevo dentro de la construcción de cada imagen de la API (con la dependencia vulnerable y con la corregida). El montaje de la Parte 0.5 se probó **en un directorio vacío** (los 21 bloques ejecutados tal cual) y dejó un proyecto **idéntico byte a byte** al del repositorio, incluida `vendor/`. Todas las salidas de esta guía se tomaron de los contenedores reales; los identificadores `GO-xxxx` y `CVE-xxxx` los imprimieron `govulncheck` y `osv-scanner`, no están escritos de memoria.

---

## Ficha de las tres debilidades

| Campo | CWE-1395 | CWE-16 | CWE-209 |
| --- | --- | --- | --- |
| Nombre MITRE | Dependency on Vulnerable Third-Party Component | Configuration | Generation of Error Message Containing Sensitive Information |
| En simple | Mi código está bien, pero **la biblioteca que usa** tiene un fallo conocido | La instalación "de fábrica" deja puertas abiertas o sin protección | El error le cuenta al atacante **cómo está construido** el sistema |
| OWASP Top 10:2025 | **A03** Software Supply Chain Failures | **A02** Security Misconfiguration | **A02** Security Misconfiguration (el mapa del curso también lo lista en A06; la S3 lo ancló en A02) |
| OWASP API Security Top 10 (2023) | Sin categoría propia; lo más cercano es **API8** (parches y componentes sin actualizar) | **API8:2023** Security Misconfiguration | **API8:2023** (mensajes de error con trazas y detalles internos) |
| Causa raíz | Se fijó una versión vieja de una biblioteca y nadie la volvió a revisar | Se dejó la configuración de desarrollo (pprof abierto, cabeceras sin poner, banner con versión) | El manejador de errores devuelve `err.Error()`, la consulta y la pila **al cliente** |
| Síntoma | `govulncheck` y `osv-scanner` listan avisos; un YAML de 235 bytes tarda ~1 s | Nmap ve el 9090; ZAP marca cabeceras ausentes | El 500 trae la clave de la base de datos |
| Tríada CIA | **A** (DoS por consumo de recursos); según el aviso, también **C** e **I** | **C** (fuga de información) y **A** (el panel permite perfilar y saturar) | **C** (credenciales y estructura internas) |
| Quién lo arregla | El **equipo de desarrollo** (actualiza) y la **tubería de CI** (lo vigila) | **Desarrollo y operaciones**: es configuración, no un fallo del lenguaje | El **servidor**: decide qué cuenta al cliente y qué guarda en la bitácora |
| Mitigación en Go | `go get gopkg.in/yaml.v2@v2.4.0`, `go mod vendor`, y `govulncheck ./...` en CI | Middleware que pone las cabeceras y quita `Server`; `ListenAndServe("127.0.0.1:9090")` | Mensaje genérico + `incidente` al azar al cliente; `log.Printf` con el detalle (sin secretos) |
| Detección | `govulncheck` (alcanzabilidad) y `osv-scanner` (coincidencia), S21: en CI | **Nmap** (qué está expuesto) y **ZAP** (cabeceras) | **ZAP** ("Application Error Disclosure") y pruebas con entradas malformadas |
| Cómo lo llama la herramienta | `GO-2022-0956`, `GO-2021-0061`, `GO-2020-0036` | ZAP: CWE-693, CWE-1021, CWE-497. Nmap no da CWE | ZAP: **CWE-550** (hijo de CWE-209) y CWE-1295 |

> **Ojo con los nombres.** Las herramientas no hablan "el CWE del curso". ZAP etiqueta con CWE más específicos (550, 497, 693, 1021, 1295) y Nmap no etiqueta nada. **Traducir** esos hallazgos a la categoría correcta (CWE-16, CWE-209) es trabajo de la persona que audita. En la Parte 2 hay una tabla de traducción.

---

# Parte 0 · Montaje

## 0.1 Prerrequisitos

- **Docker** con el daemon activo (`docker info` responde) y **Docker Compose v2** (`docker compose version`).
- **`curl`** y **bash**. En Windows, usar Git Bash o WSL para los `.sh`.
- **Internet solo para preparar las imágenes** (en casa, ver 0.4). Con las imágenes ya construidas, **el laboratorio corre sin red**.
- Opcional: **Go 1.26+** en el anfitrión, para correr `go test` fuera de Docker. No es necesario.
- Espacio en disco: las cuatro imágenes propias y la de ZAP ocupan unos 5 GB descomprimidas (los `.tar` para llevar al aula suman 1.5 GB; ver 0.4).

## 0.2 Qué es cada archivo

```txt
s18-escaneo-zap-nmap-dependencias/
├── docker-compose.yml        # 5 servicios, 2 redes (una PRIVADA sin Internet); puerto 8089 solo en 127.0.0.1
├── montar_laboratorio.sh     # construye (o no), enciende la API y verifica salud y aislamiento
├── demo.sh                   # las demos: cabeceras | errores | nmap | zap | dependencias | trazas | alcanzable | bomba
├── limpiar.sh                # apaga todo y borra las imágenes locales (down --rmi local con todos los perfiles)
├── imagenes.sh               # construir | guardar | cargar: lleva las imágenes al aula sin red
├── zap/
│   └── plan.yaml             # el plan de ZAP (Automation Framework): importa openapi.yaml, pide rutas, reporta
├── herramientas/
│   ├── nmap/Dockerfile       # Nmap sobre Debian (no hay imagen oficial)
│   └── sca/
│       ├── Dockerfile        # govulncheck + osv-scanner + copia LOCAL de sus bases de datos
│       └── sin-llamada.sh    # demo "presente en go.mod no es alcanzable"
├── reportes/                 # aquí deja ZAP zap_reporte.html y zap_reporte.json
└── api/
    ├── Dockerfile            # dos etapas; ARG DEPS elige la dependencia; go test antes de compilar; distroless nonroot
    ├── go.mod / go.sum       # INSEGURO: yaml.v2 v2.2.2
    ├── vendor/               # copia local de la dependencia (aula sin red)
    ├── deps-seguro/          # SEGURO: go.mod, go.sum y vendor/ con yaml.v2 v2.4.0
    ├── main.go               # la API con las dos versiones (aquí viven los tres CWE), comentada línea por línea
    ├── main_test.go          # 14 pruebas httptest: el fallo existe (inseguro) / desaparece (seguro)
    └── openapi.yaml          # el contrato; ZAP lo importa para conocer las rutas
```

> Orden de lectura en clase: **1)** `docker-compose.yml` (las dos redes); **2)** `api/main.go`: `cabeceras`, `errorInterno`, `direccionPanel`, `decodificarYAML`; **3)** `zap/plan.yaml`; **4)** `main_test.go`.

**Dos detalles de diseño que conviene explicar:**

1. **Dos imágenes de la API, no una.** CWE-1395 vive en `go.mod`, o sea **en tiempo de construcción**. Por eso `api-inseguro` y `api-seguro` son dos imágenes (con el argumento `DEPS`). Cambiar de modo es apagar una y encender la otra: **no reconstruye nada**.
2. **Dos redes.** `publica` solo existe para que la API pueda publicar el 8089 en `127.0.0.1`. `escaneo` es `internal: true`: **sin ruta a Internet ni a tu red local**. Las herramientas viven solo ahí. El 9090 (panel de depuración) existe únicamente en `escaneo`.

## 0.3 Levantar y verificar (salida real)

```bash
$ ./montar_laboratorio.sh inseguro --sin-construir
 Container lab-s18-api-inseguro-1 Created
 Container lab-s18-api-inseguro-1 Starting
 Container lab-s18-api-inseguro-1 Started
>> Esperando a que la API responda
>> Salud:
{"estado":"ok","modo":"inseguro"}
>> Verificacion de aislamiento (debe decir 127.0.0.1 y NO publicar el 9090):
SERVICE        PORTS
api-inseguro   127.0.0.1:8089->8080/tcp
>> El 9090 NO responde desde tu maquina: correcto (solo existe en la red privada).

>> Listo. Demos: ./demo.sh  ·  Limpieza: ./limpiar.sh
```

Debe aparecer `127.0.0.1:8089` y **no** `0.0.0.0`. La línea del 9090 la imprime el propio script después de intentar abrir `127.0.0.1:9090` desde tu máquina: si el panel respondiera, el script se detiene con un aviso.

Sin `--sin-construir`, el script construye la imagen (corre `go test` dentro del `Dockerfile`) y necesita las imágenes base en caché o Internet.

> **Hazlo 15 minutos antes de clase** y deja ya corridas las demos `nmap` y `zap` una vez: `nmap` unos 30 s y `zap` unos 20 s.

## 0.4 Dejar las imágenes listas ANTES de clase (el aula no tiene red)

Esto se hace **en casa, con Internet**, en una máquina de la **misma arquitectura** que la del aula (arm64 o amd64: un `.tar` conserva la arquitectura con que se construyó).

```bash
./imagenes.sh construir     # construye api-inseguro, api-seguro, nmap y sca; baja la imagen oficial de ZAP
```

**Opción A: construir una sola vez y no volver a tocar la red.** Con las imágenes en el Docker de la máquina que se usará en clase, basta `./montar_laboratorio.sh inseguro --sin-construir`. Comprobación honesta: apaga el Wi-Fi y corre las demos.

**Opción B: llevar las imágenes en archivos** (`docker save` / `docker load`):

```bash
$ ./imagenes.sh guardar        # en casa
5.6M  imagenes/lab-s18-api-inseguro.tar
5.6M  imagenes/lab-s18-api-seguro.tar
 56M  imagenes/lab-s18-nmap.tar
354M  imagenes/lab-s18-sca.tar
1.0G  imagenes/ghcr.io_zaproxy_zaproxy_stable.tar
```

Tamaño real de cada `.tar` (medido con `ls -l`; `du -h`, arriba, redondea a bloques y muestra un poco más):

| Imagen | Bytes | Tamaño |
| --- | ---: | --- |
| `lab-s18-api-inseguro` | 5 882 880 | 5.6 MiB |
| `lab-s18-api-seguro` | 5 884 928 | 5.6 MB |
| `lab-s18-nmap` | 58 894 848 | 56 MB |
| `lab-s18-sca` (incluye Go, `govulncheck`, `osv-scanner` y las bases de datos) | 363 521 536 | 347 MB |
| `ghcr.io/zaproxy/zaproxy:stable` (ZAP 2.17.1) | 1 049 865 216 | 1.0 GB |
| **Total** | **1 484 049 408** | **1.4 GB** (un USB de 4 GB basta) |

En el aula, **sin red**:

```bash
$ ./imagenes.sh cargar         # carga los 5 .tar (la prueba se hizo borrando antes las imágenes)
Loaded image: ghcr.io/zaproxy/zaproxy:stable
Loaded image: lab-s18-api-inseguro:latest
Loaded image: lab-s18-api-seguro:latest
Loaded image: lab-s18-nmap:latest
Loaded image: lab-s18-sca:latest
$ ./montar_laboratorio.sh inseguro --sin-construir
```

**Lo que se probó:** se guardaron los cinco `.tar`, se borraron las cinco imágenes, se cargaron de nuevo y el laboratorio arrancó con `--sin-construir`. Y las herramientas **no tienen Internet por diseño** (red `internal`). Prueba directa desde el contenedor de análisis de dependencias:

```bash
$ docker compose run --rm --no-deps sca sh -c 'curl -m 4 -sS https://vuln.go.dev/index/db.json'
curl: (6) Could not resolve host: vuln.go.dev
curl salio con codigo 6
```

Por eso `govulncheck` se invoca con `-db file:///vulndb` y `osv-scanner` con `--offline`: las bases de datos se copiaron **al construir la imagen** (4 889 avisos de Go; instantánea del 4 de diciembre de 2026 a las 21:12 UTC). **Una instantánea envejece:** para un escaneo real, reconstruye `lab-s18-sca` el día del escaneo (ver Parte 5).

## 0.5 Montaje desde cero (copiar y pegar)

Todo lo que sigue se probó en un directorio vacío. **Cada bloque crea un archivo completo**; pégalos en orden dentro de una terminal con bash.

**Paso 1 · carpetas**

```bash
mkdir -p s18-escaneo-zap-nmap-dependencias/{api,herramientas/nmap,herramientas/sca,zap,reportes}
cd s18-escaneo-zap-nmap-dependencias
```

**Paso 2 · el módulo de Go** (`go.mod`). El módulo se llama `escuela/lab`; la única dependencia de terceros es `gopkg.in/yaml.v2`, **fijada a propósito en la versión vieja v2.2.2** (esa es CWE-1395).

```bash
cat > api/go.mod <<'EOF'
module escuela/lab

go 1.26.0

require gopkg.in/yaml.v2 v2.2.2
EOF
```

**Paso 3 · la API** (`main.go`). Es el archivo central; cada línea está comentada.

```bash
cat > api/main.go <<'EOF'
// =============================================================================
//  main.go  ·  Laboratorio S18: escaneo de vulnerabilidades (CWE-1395, CWE-16, CWE-209)
//  Seguridad en Desarrollo de Software (DSING007) — Universidad Nueva Galicia
// =============================================================================
//
//  QUE HACE ESTE PROGRAMA
//  ----------------------
//  Es una API pequena de alumnos con DOS personalidades (variable MODO):
//      MODO=inseguro  la API "de fabrica": cabeceras de seguridad ausentes,
//                     errores con todos los detalles internos, un puerto de
//                     depuracion abierto a la red y una dependencia vieja.
//      MODO=seguro    la misma API endurecida.
//
//  Las TRES herramientas de la sesion la escanean desde OTROS contenedores:
//      Nmap     descubre que puertos y servicios estan expuestos   (CWE-16)
//      ZAP      encuentra cabeceras faltantes y errores verbosos   (CWE-16, CWE-209)
//      govulncheck / osv-scanner  encuentran la dependencia vulnerable (CWE-1395)
//
//  CWE DE HOY
//  ----------
//  CWE-1395  Dependency on Vulnerable Third-Party Component
//            gopkg.in/yaml.v2 en la version v2.2.2 (en api/go.mod) tiene
//            vulnerabilidades REALES y publicas; /importar la usa. La version
//            corregida esta en api/deps-seguro/ (no se corrige en este archivo).
//  CWE-16    Configuration
//            Cabeceras de seguridad ausentes, cabecera Server que revela
//            version, y un puerto de depuracion (pprof) abierto a la red.
//  CWE-209   Generation of Error Message Containing Sensitive Information
//            Un id mal escrito devuelve la consulta, la cadena de conexion a la
//            base de datos y la traza de la pila.
//
//  AVISO ETICO-LEGAL
//  -----------------
//  Escanear sistemas ajenos sin autorizacion es delito (Codigo Penal Federal,
//  arts. 211 bis 1 a 211 bis 7). Todo lo de este laboratorio se escanea SOLO
//  dentro de la red privada de Docker o en 127.0.0.1. Uso academico.
// =============================================================================

// 'package main' declara que este archivo forma un PROGRAMA EJECUTABLE.
package main

import (
	"crypto/rand"    // para fabricar el identificador de incidente al azar
	"encoding/hex"   // para escribir ese identificador como texto
	"encoding/json"  // leer y escribir JSON
	"errors"         // para crear y comparar errores
	"io"             // para leer el cuerpo de la peticion
	"log"            // bitacora del servidor
	"net/http"       // el servidor web
	"net/http/pprof" // el panel de depuracion de Go (perfilado en vivo)
	"os"             // para leer variables de entorno
	"runtime/debug"  // para obtener la traza de la pila
	"strconv"        // para convertir texto a numero
	"strings"        // para limpiar texto
	"time"           // tiempos limite del servidor

	"gopkg.in/yaml.v2" // LA DEPENDENCIA DE TERCEROS (CWE-1395): lee YAML
)

// alumno es un registro de la "base de datos" (vive en memoria).
type alumno struct {
	ID       int     `json:"id"`       // numero de lista
	Nombre   string  `json:"nombre"`   // nombre completo
	Promedio float64 `json:"promedio"` // calificacion final
}

// alumnos son los datos de prueba (sinteticos, no son personas reales).
var alumnos = []alumno{
	{ID: 1, Nombre: "Ana Torres", Promedio: 9.4},
	{ID: 2, Nombre: "Bruno Diaz", Promedio: 8.1},
	{ID: 3, Nombre: "Carla Ruiz", Promedio: 7.6},
}

// Cadena de conexion FICTICIA a una base de datos que no existe. Esta en el
// codigo para que se vea lo que un mensaje de error verboso puede regalar.
// En un sistema real vive en un gestor de secretos (S10), nunca en el codigo.
const cadenaConexion = "postgres://app_escuela:Cl4ve-BD-Lab@db-interna:5432/escuela?sslmode=disable"

// maxCuerpo limita el cuerpo de /importar a 64 KiB (en los dos modos).
const maxCuerpo = 64 << 10

// main es la PUERTA DE ENTRADA del programa.
func main() {
	// Leemos MODO del entorno; cualquier valor distinto de "seguro" es inseguro.
	modo := strings.ToLower(strings.TrimSpace(os.Getenv("MODO")))
	if modo != "seguro" {
		modo = "inseguro"
	}
	log.Printf("API S18 iniciando en MODO=%s", modo)

	// ---- Puerto de DEPURACION (pprof) -----------------------------------------
	// Dos servidores en el mismo programa: la API (:8080) y el panel (:9090).
	go func() {
		// Direccion en la que escucha el panel de depuracion (ver direccionPanel).
		direccion := direccionPanel(modo)
		srv := &http.Server{Addr: direccion, Handler: panelDepuracion(), ReadHeaderTimeout: 5 * time.Second}
		log.Printf("panel de depuracion en %s", direccion)
		// ListenAndServe bloquea hasta que el servidor termina; si falla, lo anotamos.
		if err := srv.ListenAndServe(); err != nil {
			log.Printf("panel de depuracion detenido: %v", err)
		}
	}()

	// ---- La API ----------------------------------------------------------------
	api := &http.Server{
		Addr:              ":8080",         // puerto interno del contenedor
		Handler:           rutas(modo),     // las rutas, envueltas en el middleware de cabeceras
		ReadHeaderTimeout: 5 * time.Second, // evita clientes que nunca terminan de enviar cabeceras
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      20 * time.Second,
	}
	// Si ListenAndServe regresa, es porque fallo: log.Fatal imprime y termina.
	log.Fatal(api.ListenAndServe())
}

// direccionPanel decide en QUE interfaz escucha el panel de depuracion.
func direccionPanel(modo string) string {
	if modo == "seguro" {
		// ================== VERSION SEGURA (mitiga CWE-16) ==================
		// Solo el propio contenedor ve este puerto: 127.0.0.1 es "yo mismo".
		return "127.0.0.1:9090"
	}
	// ================== VERSION INSEGURA (CWE-16) ==================
	// ":9090" = TODAS las interfaces: cualquiera en la red lo puede alcanzar.
	return ":9090"
}

// panelDepuracion arma las rutas de pprof (perfilado: pilas, memoria, CPU).
// Es una herramienta LEGITIMA de desarrollo; el error es dejarla a la vista.
func panelDepuracion() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/debug/pprof/", pprof.Index)          // indice del panel
	mux.HandleFunc("/debug/pprof/cmdline", pprof.Cmdline) // linea de comandos del proceso
	mux.HandleFunc("/debug/pprof/profile", pprof.Profile) // perfil de CPU
	mux.HandleFunc("/debug/pprof/symbol", pprof.Symbol)   // simbolos
	mux.HandleFunc("/debug/pprof/trace", pprof.Trace)     // traza de ejecucion
	return mux
}

// rutas construye el enrutador de la API y lo envuelve con las cabeceras.
func rutas(modo string) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", inicio)                     // pagina HTML de bienvenida (ZAP evalua sus cabeceras)                              // el enrutador
	mux.HandleFunc("GET /salud", salud(modo))              // sonda de salud
	mux.HandleFunc("GET /alumnos/{id}", alumnoPorID(modo)) // CWE-209 vive aqui
	mux.HandleFunc("POST /importar", importar(modo))       // CWE-1395 vive aqui
	return cabeceras(modo, mux)                            // CWE-16 (cabeceras) vive aqui
}

// cabeceras es un MIDDLEWARE: una funcion que envuelve a todas las rutas y
// agrega cabeceras HTTP a CADA respuesta.
func cabeceras(modo string, siguiente http.Handler) http.Handler {
	// http.HandlerFunc convierte una funcion comun en un manejador HTTP.
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header() // las cabeceras de la respuesta que vamos a enviar
		if modo == "seguro" {
			// ================== VERSION SEGURA (mitiga CWE-16) ==================
			// Esta API solo devuelve JSON: ningun recurso debe cargarse ni incrustarse.
			h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; form-action 'none'; base-uri 'none'")
			h.Set("X-Content-Type-Options", "nosniff") // el navegador no "adivina" el tipo
			h.Set("X-Frame-Options", "DENY")           // nadie puede meter la API en un <iframe>
			h.Set("Referrer-Policy", "no-referrer")    // no filtra la URL de origen
			h.Set("Cache-Control", "no-store")         // las respuestas no se guardan en cache
			h.Set("Permissions-Policy", "geolocation=(), camera=(), microphone=()")
			h.Set("Cross-Origin-Resource-Policy", "same-origin") // aislamiento (Spectre)
			h.Set("Cross-Origin-Opener-Policy", "same-origin")
			h.Set("Cross-Origin-Embedder-Policy", "require-corp")
		} else {
			// ================== VERSION INSEGURA (CWE-16) ==================
			// Ni una cabecera de proteccion, y ademas la cabecera Server REGALA
			// el nombre y la version del programa y del lenguaje.
			h.Set("Server", "escuela-api/1.4.2 (go1.26; debug=on)")
			h.Set("X-Powered-By", "Go net/http")
		}
		siguiente.ServeHTTP(w, r) // continuamos con la ruta que corresponda
	})
}

// inicio sirve una pagina HTML minima. Una API real suele tener una: documentacion,
// pagina de estado, etc. Importa porque ZAP solo exige CSP y anti-clickjacking
// a las respuestas HTML (a un JSON no se las pide).
func inicio(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = io.WriteString(w, `<!doctype html><html lang="es"><head><meta charset="utf-8"><title>API de alumnos</title></head>`+
		`<body><h1>API de alumnos (laboratorio S18)</h1>`+
		`<p>Prueba <a href="/salud">/salud</a> o <a href="/alumnos/1">/alumnos/1</a>.</p></body></html>`)
}

// salud responde que el servicio esta vivo y en que modo corre.
func salud(modo string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		responderJSON(w, http.StatusOK, map[string]string{"estado": "ok", "modo": modo})
	}
}

// alumnoPorID devuelve un alumno. Aqui vive CWE-209.
func alumnoPorID(modo string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		idTexto := r.PathValue("id")     // el {id} de la URL, como texto
		id, err := strconv.Atoi(idTexto) // lo convertimos a numero; si no es numero, err != nil
		if err != nil {
			// ---- El id no es un numero: aqui se decide cuanto contamos ----
			errorInterno(modo, w, http.StatusBadRequest, err, idTexto)
			return
		}
		for _, a := range alumnos { // buscamos en los datos de prueba
			if a.ID == id {
				responderJSON(w, http.StatusOK, a)
				return
			}
		}
		// No existe: 404 con mensaje corto y generico en los dos modos.
		responderJSON(w, http.StatusNotFound, map[string]string{"error": "alumno no encontrado"})
	}
}

// errorInterno decide que ve el CLIENTE y que queda en la BITACORA.
func errorInterno(modo string, w http.ResponseWriter, estado int, causa error, idTexto string) {
	if modo == "seguro" {
		// ================== VERSION SEGURA (mitiga CWE-209) ==================
		// 1) Un identificador al azar para que soporte pueda ligar queja y bitacora.
		incidente := nuevoIncidente()
		// 2) El detalle TECNICO se queda en la bitacora del servidor (sin la cadena
		//    de conexion ni secretos; evitar secretos en logs es CWE-532, S22).
		log.Printf("incidente=%s id_invalido causa=%v", incidente, causa)
		// 3) El cliente solo recibe un mensaje generico y el identificador.
		responderJSON(w, estado, map[string]string{
			"error":     "solicitud invalida",
			"incidente": incidente,
		})
		return
	}
	// ================== VERSION INSEGURA (CWE-209) ==================
	// Se devuelve TODO al cliente: el texto del error interno, la consulta SQL
	// armada con su entrada, la cadena de conexion con usuario y clave, la ruta
	// del archivo con la linea, y la traza completa de la pila.
	responderJSON(w, http.StatusInternalServerError, map[string]string{
		"error":    "Internal Server Error: " + causa.Error(),
		"consulta": "SELECT id, nombre, promedio FROM alumnos WHERE id = '" + idTexto + "'",
		"conexion": cadenaConexion,
		"archivo":  "/src/main.go",
		"traza":    string(debug.Stack()),
	})
}

// nuevoIncidente fabrica un identificador aleatorio de 8 caracteres hex.
func nuevoIncidente() string {
	b := make([]byte, 4) // 4 bytes = 8 caracteres hexadecimales
	_, _ = rand.Read(b)  // rellena con bytes aleatorios del sistema operativo
	return hex.EncodeToString(b)
}

// errYAML es el error generico que ve el cliente cuando el YAML no sirve.
var errYAML = errors.New("yaml invalido")

// decodificarYAML lee un documento YAML con la biblioteca de terceros.
// ESTA es la llamada que govulncheck encuentra alcanzable desde main().
func decodificarYAML(datos []byte) (map[string]interface{}, error) {
	var doc map[string]interface{} // un mapa generico: expande todos los alias
	if err := yaml.Unmarshal(datos, &doc); err != nil {
		return nil, err
	}
	return doc, nil
}

// importar recibe un documento YAML con calificaciones. Aqui vive CWE-1395.
func importar(modo string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// MaxBytesReader corta cuerpos de mas de 64 KiB (en AMBOS modos).
		cuerpo, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxCuerpo))
		if err != nil {
			responderJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "cuerpo demasiado grande"})
			return
		}
		doc, err := decodificarYAML(cuerpo) // <-- la biblioteca vulnerable (en inseguro)
		if err != nil {
			if modo == "seguro" {
				log.Printf("yaml rechazado: %v", err) // detalle solo en la bitacora
				responderJSON(w, http.StatusBadRequest, map[string]string{"error": errYAML.Error()})
				return
			}
			responderJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		responderJSON(w, http.StatusOK, map[string]int{"claves": len(doc)})
	}
}

// responderJSON escribe una respuesta JSON con el codigo de estado dado.
func responderJSON(w http.ResponseWriter, estado int, cuerpo any) {
	w.Header().Set("Content-Type", "application/json") // le decimos al cliente que es JSON
	w.WriteHeader(estado)                              // codigo HTTP (200, 400, 404...)
	_ = json.NewEncoder(w).Encode(cuerpo)              // convertimos a JSON y lo enviamos
}
EOF
```

**Paso 4 · las pruebas** (`main_test.go`).

```bash
cat > api/main_test.go <<'EOF'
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
EOF
```

**Paso 5 · el contrato** (`openapi.yaml`). ZAP lo importa para conocer las rutas.

```bash
cat > api/openapi.yaml <<'EOF'
openapi: 3.0.3
info:
  title: API de alumnos (laboratorio S18)
  version: "1.0"
  description: >
    API didactica para practicar escaneo de vulnerabilidades. Solo se escanea
    dentro del laboratorio (127.0.0.1 y la red privada de Docker).
servers:
  - url: http://api:8080
paths:
  /:
    get:
      summary: Pagina de bienvenida (HTML)
      responses:
        "200":
          description: Pagina HTML
          content:
            text/html:
              schema: { type: string }
  /salud:
    get:
      summary: Sonda de salud
      responses:
        "200":
          description: El servicio esta vivo
          content:
            application/json:
              schema:
                type: object
                properties:
                  estado: { type: string, example: ok }
                  modo: { type: string, example: inseguro }
  /alumnos/{id}:
    get:
      summary: Consulta un alumno por numero de lista
      parameters:
        - name: id
          in: path
          required: true
          schema: { type: integer, example: 1 }
      responses:
        "200":
          description: El alumno
          content:
            application/json:
              schema:
                type: object
                properties:
                  id: { type: integer, example: 1 }
                  nombre: { type: string, example: Ana Torres }
                  promedio: { type: number, example: 9.4 }
        "400":
          description: Identificador invalido
        "404":
          description: No existe el alumno
  /importar:
    post:
      summary: Importa calificaciones desde un documento YAML (maximo 64 KiB)
      requestBody:
        required: true
        content:
          application/x-yaml:
            schema: { type: string, example: "ana: 9.4" }
      responses:
        "200":
          description: Numero de claves importadas
          content:
            application/json:
              schema:
                type: object
                properties:
                  claves: { type: integer, example: 1 }
        "400":
          description: YAML invalido
        "413":
          description: Cuerpo demasiado grande
EOF
```

**Paso 6 · la receta de la API** (`api/Dockerfile`) y un `.dockerignore`.

```bash
cat > api/Dockerfile <<'EOF'
# ============================================================================
#  Dockerfile  ·  Receta para empaquetar la API de S18 en una imagen
#  Seguridad en Desarrollo de Software (DSING007) — Universidad Nueva Galicia
# ----------------------------------------------------------------------------
#  Dos etapas (compilar y ejecutar) y dependencias vendorizadas (-mod=vendor):
#  la imagen se construye sin Internet. Los comentarios solo pueden ir en
#  lineas propias que empiezan con #.
#
#  Novedad de S18: el argumento DEPS elige QUE VERSION de la dependencia entra
#  al binario. "inseguro" usa api/go.mod (yaml.v2 v2.2.2, vulnerable);
#  "seguro" usa api/deps-seguro/ (yaml.v2 v2.4.0, corregida).
# ============================================================================

# ---- ETAPA 1: compilar -----------------------------------------------------
FROM golang:1.26 AS build
# DEPS llega desde docker-compose.yml (build.args). Por defecto, inseguro.
ARG DEPS=inseguro
WORKDIR /src
COPY go.mod go.sum ./
COPY vendor/ vendor/
COPY deps-seguro/ deps-seguro/
COPY *.go openapi.yaml ./
# Si DEPS=seguro, reemplazamos go.mod, go.sum y vendor/ por los corregidos.
RUN if [ "$DEPS" = "seguro" ]; then rm -rf go.mod go.sum vendor && cp -r deps-seguro/go.mod deps-seguro/go.sum deps-seguro/vendor . ; fi
# Dejamos a la vista (en el registro de la construccion) que version entro.
RUN echo "DEPS=$DEPS" && grep yaml.v2 go.mod
# Corremos las pruebas DENTRO de la construccion: si algo falla, no hay imagen.
RUN CGO_ENABLED=0 go test -mod=vendor -count=1 .
RUN CGO_ENABLED=0 go build -mod=vendor -o /bin/api .

# ---- ETAPA 2: ejecutar ------------------------------------------------------
# distroless: sin shell ni utilidades = menor superficie de ataque.
FROM gcr.io/distroless/static-debian12
WORKDIR /app
COPY --from=build /bin/api /app/api
COPY --from=build /src/openapi.yaml /app/openapi.yaml
# La API (8080) y el panel de depuracion (9090). Ninguno se publica al anfitrion.
EXPOSE 8080 9090
# Corremos como usuario sin privilegios (minimo privilegio).
USER nonroot:nonroot
ENTRYPOINT ["/app/api"]
EOF
```

```bash
cat > api/.dockerignore <<'EOF'
.DS_Store
EOF
```

**Paso 7 · `vendor/` y `go.sum` (necesita Internet y Docker; no necesitas Go instalado).** Se generan **dos** juegos: el inseguro (v2.2.2) en `api/` y el seguro (v2.4.0) en `api/deps-seguro/`. Es la única vez que el proyecto toca la red.

```bash
cd api
docker run --rm -v "$PWD":/src -w /src golang:1.26 sh -c '
  go mod tidy && go mod vendor                       # inseguro: api/go.sum y api/vendor
  mkdir /tmp/seguro && cp main.go go.mod /tmp/seguro/ && cd /tmp/seguro
  sed -i "s/v2.2.2/v2.4.0/" go.mod                   # la unica diferencia: la version
  go mod tidy && go mod vendor
  mkdir -p /src/deps-seguro && cp -r go.mod go.sum vendor /src/deps-seguro/'
# En Linux los archivos quedan como root: recuperarlos
[ "$(uname)" = Linux ] && sudo chown -R "$USER" . || true
cd ..
```

Comprobación: `api/vendor/gopkg.in/yaml.v2` y `api/deps-seguro/vendor/gopkg.in/yaml.v2` existen, y `grep yaml api/go.mod api/deps-seguro/go.mod` muestra `v2.2.2` y `v2.4.0`.

**Paso 8 · Nmap y análisis de dependencias** (`herramientas/`).

```bash
cat > herramientas/nmap/Dockerfile <<'EOF'
# ============================================================================
#  herramientas/nmap/Dockerfile  ·  Nmap en una imagen Debian (S18)
# ----------------------------------------------------------------------------
#  Nmap no tiene imagen oficial: se instala con apt sobre Debian estable.
#  Esta construccion SI necesita Internet (apt). Hazla en casa y lleva la
#  imagen al aula con "docker save" (ver README, Parte 0).
#  Los comentarios solo pueden ir en lineas propias que empiezan con #.
# ============================================================================
FROM debian:trixie
# --no-install-recommends: solo lo indispensable. Borramos las listas de apt
# para no inflar la imagen.
RUN apt-get update \
 && apt-get install -y --no-install-recommends nmap \
 && rm -rf /var/lib/apt/lists/*
# Cualquier argumento del "docker compose run" se pasa directo a nmap.
ENTRYPOINT ["nmap"]
EOF
```

```bash
cat > herramientas/sca/Dockerfile <<'EOF'
# ============================================================================
#  herramientas/sca/Dockerfile  ·  Analisis de dependencias (S18)
#  govulncheck (oficial de Go) + osv-scanner (Google/OpenSSF) + una COPIA LOCAL
#  de las bases de vulnerabilidades, para trabajar SIN Internet en el aula.
#  El contexto de construccion es la carpeta de la sesion (ver docker-compose.yml).
#  Esta construccion SI necesita Internet (go install y descarga de las bases).
#  Los comentarios solo pueden ir en lineas propias que empiezan con #.
# ============================================================================

# ---- ETAPA 1: instalar las herramientas y descargar las bases --------------
FROM golang:1.26 AS herramientas
# Versiones FIJAS: asi la clase de manana da lo mismo que la de hoy.
# (osv-scanner v2.6 y v2.7 ya exigen Go 1.27; con Go 1.26 la ultima instalable es v2.5.1.)
RUN go install golang.org/x/vuln/cmd/govulncheck@v1.10.0 \
 && go install github.com/google/osv-scanner/v2/cmd/osv-scanner@v2.5.1
# 1) Copia de la base de Go (vuln.go.dev): el indice y un archivo JSON por aviso.
#    govulncheck la leera despues con -db file:///vulndb
RUN mkdir -p /vulndb/index /vulndb/ID && cd /vulndb \
 && for f in db.json modules.json vulns.json; do curl -fsS "https://vuln.go.dev/index/$f" -o "index/$f"; done \
 && for f in db.json.gz modules.json.gz vulns.json.gz; do curl -fsS "https://vuln.go.dev/index/$f" -o "index/$f"; done \
 && grep -o '"id":"GO-[0-9]*-[0-9]*"' index/vulns.json | cut -d'"' -f4 \
    | xargs -P 16 -I{} curl -fsS "https://vuln.go.dev/ID/{}.json" -o "ID/{}.json" \
 && echo "avisos descargados: $(ls ID | wc -l)" && cat index/db.json
# 2) Copia de la base de osv-scanner (ecosistema Go): un escaneo de prueba con
#    --download-offline-databases la deja en la cache; despues se usa con --offline.
ENV XDG_CACHE_HOME=/cache
COPY api/go.mod /tmp/prueba/go.mod
RUN osv-scanner scan source --offline-vulnerabilities --download-offline-databases -L /tmp/prueba/go.mod || true

# ---- ETAPA 2: imagen de trabajo ---------------------------------------------
FROM golang:1.26
COPY --from=herramientas /go/bin/govulncheck /go/bin/osv-scanner /usr/local/bin/
COPY --from=herramientas /vulndb /vulndb
COPY --from=herramientas /cache /cache
# Sin red para Go: nada se descarga. Solo se usan las carpetas vendor/.
ENV XDG_CACHE_HOME=/cache GOFLAGS=-mod=vendor GOPROXY=off GOTOOLCHAIN=local GOVULNDB=file:///vulndb
# El codigo a analizar: dos copias del proyecto. "inseguro" es api/ tal cual
# (yaml.v2 v2.2.2); "seguro" es api/ con go.mod, go.sum y vendor/ de deps-seguro/.
COPY api/ /fuente/inseguro/
COPY api/ /fuente/seguro/
RUN cd /fuente/seguro && rm -rf go.mod go.sum vendor \
 && cp -r deps-seguro/go.mod deps-seguro/go.sum deps-seguro/vendor .
COPY herramientas/sca/sin-llamada.sh /usr/local/bin/sin-llamada.sh
WORKDIR /fuente
EOF
```

```bash
cat > herramientas/sca/sin-llamada.sh <<'EOF'
#!/bin/sh
# ============================================================================
#  sin-llamada.sh  ·  "Presente en go.mod" NO es lo mismo que "alcanzable"
#  Hace una COPIA del proyecto inseguro, le quita la UNICA llamada a
#  yaml.Unmarshal (deja la dependencia importada y fijada en v2.2.2) y corre
#  las herramientas. Corre dentro del contenedor "sca"; la copia vive en
#  /tmp y se destruye con el contenedor.
# ============================================================================
set -eu
cp -r /fuente/inseguro /tmp/sin-llamada
cd /tmp/sin-llamada
# Reemplazamos la llamada por "sin error" y conservamos el import con un
# uso que NO ejecuta codigo vulnerable (solo nombra un tipo).
sed -i 's/yaml.Unmarshal(datos, &doc)/error(nil)/' main.go
printf '\nvar _ = yaml.MapSlice{}\n' >> main.go
grep -n -E 'yaml\.(Unmarshal|MapSlice)|error\(nil\)' main.go
echo
echo ">> govulncheck (alcanzabilidad: llama tu codigo a la funcion vulnerable?)"
govulncheck -db file:///vulndb ./... || true
echo
echo ">> osv-scanner clasico (--no-call-analysis=go): solo coincidencia modulo + version"
osv-scanner scan source --offline --no-call-analysis=go -L go.mod 2>&1 | grep -E 'Total|GO-20' || true
echo
echo ">> osv-scanner con analisis de llamadas (lo normal en la v2): oculta lo no alcanzable"
osv-scanner scan source --offline -L go.mod 2>&1 | grep -E 'Total|GO-20' || true
EOF
```

**Paso 9 · el plan de ZAP** (`zap/plan.yaml`).

```bash
cat > zap/plan.yaml <<'EOF'
# Plan de ZAP (Automation Framework) para el laboratorio S18.
# Solo ataca http://api:8080, dentro de la red privada de Docker.
env:
  contexts:
    - name: s18
      urls:
        - http://api:8080
      includePaths:
        - http://api:8080.*
  parameters:
    failOnError: true
    failOnWarning: false
    progressToStdout: true
jobs:
  # 1) Importa el contrato OpenAPI: ZAP aprende las rutas.
  - type: openapi
    parameters:
      apiFile: /zap/openapi.yaml
      targetUrl: http://api:8080
      context: s18
  # 2) Peticiones a mano: la pagina HTML de inicio y ids mal escritos (como los haria
  #    un usuario torpe o un atacante), que provocan el error verboso (CWE-209).
  #    Se repiten 3 veces porque el analisis pasivo de ZAP es concurrente y, con
  #    una sola peticion, a veces se le pierde una alerta (lo medimos: ~1 de cada 8).
  - type: requestor
    requests:
      - { url: "http://api:8080/", method: GET, name: pagina-de-inicio-1 }
      - { url: "http://api:8080/", method: GET, name: pagina-de-inicio-2 }
      - { url: "http://api:8080/", method: GET, name: pagina-de-inicio-3 }
      - { url: "http://api:8080/alumnos/abc", method: GET, name: id-mal-escrito-1 }
      - { url: "http://api:8080/alumnos/uno", method: GET, name: id-mal-escrito-2 }
      - { url: "http://api:8080/alumnos/dos", method: GET, name: id-mal-escrito-3 }
  # 3) Espera a que ZAP termine de analizar (pasivamente) todas las respuestas:
  #    una pausa fija de 5 s y luego la espera del analisis pasivo.
  - type: delay
    parameters:
      time: "00:05"
  - type: passiveScan-wait
    parameters:
      maxDuration: 2
  # 4) Reportes en /zap/wrk (carpeta reportes/ del laboratorio).
  - type: report
    parameters:
      template: traditional-html
      reportDir: /zap/wrk
      reportFile: zap_reporte
  - type: report
    parameters:
      template: traditional-json
      reportDir: /zap/wrk
      reportFile: zap_reporte
EOF
```

**Paso 10 · el director de orquesta** (`docker-compose.yml`).

```bash
cat > docker-compose.yml <<'EOF'
# ============================================================================
#  docker-compose.yml  ·  El "director de orquesta" del laboratorio S18
#  Seguridad en Desarrollo de Software (DSING007) — Universidad Nueva Galicia
# ----------------------------------------------------------------------------
#  En YAML, # es COMENTARIO y la SANGRIA (espacios, nunca tabuladores) define
#  la jerarquia.
#
#  Cinco servicios:
#    api-inseguro  el OBJETIVO en su version de fabrica   (perfil "inseguro")
#    api-seguro    el mismo objetivo, endurecido           (perfil "seguro")
#                  Solo uno corre a la vez. Ambos se ven como "api" en la red.
#                  Cada uno lleva SU PROPIA version de la dependencia, por eso
#                  son dos imagenes: cambiar de modo NO obliga a reconstruir.
#    nmap   escaner de puertos y servicios           (bajo demanda)
#    zap    escaner web OWASP ZAP (imagen oficial)   (bajo demanda)
#    sca    govulncheck y osv-scanner                (bajo demanda)
#  Las tres herramientas estan en el perfil "herramientas": no arrancan con
#  'up'; se lanzan con 'docker compose run' (lo hace demo.sh).
#
#  DOS REDES (esto es el confinamiento del laboratorio):
#    publica  la red normal de Docker; solo existe para que la API pueda
#             publicar su puerto en 127.0.0.1.
#    escaneo  red PRIVADA e "internal": sin salida a Internet. Aqui viven las
#             herramientas. Solo ven a la API (por el nombre "api") y a nadie
#             mas: el escaneo no puede salirse del laboratorio.
# ============================================================================
# Nombre FIJO del proyecto: asi las imagenes se llaman igual en todas las
# maquinas (lab-s18-api-inseguro, lab-s18-nmap...) y 'docker save' las encuentra.
name: lab-s18

networks:
  publica: {}
  escaneo:
    internal: true # sin ruta hacia Internet ni hacia tu red local

services:
  # ---- El objetivo, version INSEGURA ---------------------------------------
  api-inseguro:
    build:
      context: ./api                  # construye con api/Dockerfile
      args:
        DEPS: inseguro                # go.mod de api/: yaml.v2 v2.2.2 (vulnerable)
    environment:
      MODO: inseguro
    profiles: ["inseguro"]
    ports:
      # SOLO en 127.0.0.1 (tu maquina), puerto 8089. Con "8089:8080" a secas
      # quedaria abierto a toda la red del aula. NO. El puerto 9090 (panel de
      # depuracion) NO se publica: solo existe dentro de la red privada.
      - "127.0.0.1:8089:8080"
    networks:
      publica: {}
      escaneo:
        aliases: [api]                # las herramientas lo llaman "api"

  # ---- El objetivo, version SEGURA ------------------------------------------
  api-seguro:
    build:
      context: ./api
      args:
        DEPS: seguro                  # api/deps-seguro: yaml.v2 v2.4.0 (corregida)
    environment:
      MODO: seguro
    profiles: ["seguro"]
    ports:
      - "127.0.0.1:8089:8080"         # el mismo puerto: nunca corren los dos a la vez
    networks:
      publica: {}
      escaneo:
        aliases: [api]

  # ---- Nmap (bajo demanda) ---------------------------------------------------
  nmap:
    build:
      context: .
      dockerfile: herramientas/nmap/Dockerfile
    profiles: ["herramientas"]
    networks: [escaneo]               # solo ve a la API

  # ---- OWASP ZAP (bajo demanda) ----------------------------------------------
  zap:
    image: ghcr.io/zaproxy/zaproxy:stable   # imagen oficial del proyecto ZAP
    profiles: ["herramientas"]
    volumes:
      - ./reportes:/zap/wrk:rw        # aqui deja ZAP sus reportes
      - ./api/openapi.yaml:/zap/openapi.yaml:ro
      - ./zap/plan.yaml:/zap/plan.yaml:ro
    networks: [escaneo]

  # ---- Analisis de dependencias (bajo demanda) --------------------------------
  sca:
    build:
      context: .
      dockerfile: herramientas/sca/Dockerfile
    profiles: ["herramientas"]
    networks: [escaneo]               # no necesita red, pero asi se comprueba que no la usa
EOF
```

**Paso 11 · los scripts.**

```bash
cat > montar_laboratorio.sh <<'EOF'
#!/usr/bin/env bash
# ============================================================================
#  montar_laboratorio.sh  ·  Enciende y verifica el laboratorio S18
#  Uso:  ./montar_laboratorio.sh [inseguro|seguro] [--sin-construir]
#    --sin-construir  no construye: usa las imagenes que ya existen (para el
#                     aula sin red, despues de "docker load"; ver README 0.4)
# ============================================================================
# Modo estricto: si algo falla, el guion se DETIENE.
set -euo pipefail
cd "$(dirname "$0")"
MODO="${1:-inseguro}"
CONSTRUIR="--build"; [[ "${2:-}" == "--sin-construir" ]] && CONSTRUIR="--no-build"
if [[ "$MODO" != "inseguro" && "$MODO" != "seguro" ]]; then
  echo "Uso: $0 [inseguro|seguro] [--sin-construir]" >&2; exit 1
fi
command -v docker >/dev/null || { echo "Falta Docker" >&2; exit 1; }
docker info >/dev/null 2>&1 || { echo "El daemon de Docker no esta activo" >&2; exit 1; }
command -v curl >/dev/null || { echo "Falta curl" >&2; exit 1; }

# Un solo objetivo a la vez: apagamos el otro modo (si estaba encendido).
OTRO="seguro"; [[ "$MODO" == "seguro" ]] && OTRO="inseguro"
COMPOSE_PROFILES="$OTRO" docker compose rm -sf "api-$OTRO" >/dev/null 2>&1 || true

echo ">> Levantando la API en MODO=$MODO (solo 127.0.0.1:8089)"
# La construccion corre las pruebas (go test) dentro del Dockerfile.
COMPOSE_PROFILES="$MODO" docker compose up -d "$CONSTRUIR" "api-$MODO"

echo ">> Esperando a que la API responda"
for i in $(seq 1 30); do
  curl -fs http://127.0.0.1:8089/salud >/dev/null 2>&1 && break
  sleep 1
done
echo ">> Salud:"; curl -s http://127.0.0.1:8089/salud
echo ">> Verificacion de aislamiento (debe decir 127.0.0.1 y NO publicar el 9090):"
COMPOSE_PROFILES="$MODO" docker compose ps --format "table {{.Service}}\t{{.Ports}}"
if COMPOSE_PROFILES="$MODO" docker compose ps --format '{{.Ports}}' | grep -q '0\.0\.0\.0'; then
  echo "PELIGRO: un puerto quedo publicado en 0.0.0.0. Ejecuta ./limpiar.sh" >&2; exit 1
fi
if curl -s -m 2 http://127.0.0.1:9090/ >/dev/null 2>&1; then
  echo "PELIGRO: el panel de depuracion (9090) responde desde tu maquina" >&2; exit 1
fi
echo ">> El 9090 NO responde desde tu maquina: correcto (solo existe en la red privada)."
echo
echo ">> Listo. Demos: ./demo.sh  ·  Limpieza: ./limpiar.sh"
EOF
```

```bash
cat > demo.sh <<'EOF'
#!/usr/bin/env bash
# ============================================================================
#  demo.sh  ·  Las demostraciones de la clase S18, cada una con un nombre
#  Uso:  ./demo.sh <demo> [inseguro|seguro]
#  Las herramientas corren en la red PRIVADA "escaneo" de Docker (sin salida a
#  Internet) y solo ven a la API. Lo demas va a 127.0.0.1:8089. NINGUNA demo
#  apunta a otro destino: el escaneo fuera del laboratorio es delito.
# ============================================================================
set -euo pipefail
cd "$(dirname "$0")"
DEMO="${1:-ayuda}"
MODO="${2:-inseguro}"
# Destino FIJO de las demos que se lanzan desde tu maquina.
API="http://127.0.0.1:8089"
# "docker compose run --rm --no-deps X" crea un contenedor de la herramienta,
# lo ejecuta y lo borra. --no-deps: no toca la API que ya esta encendida.
herramienta() { docker compose run --rm --no-deps -T "$@" 2>&1 | grep -v -E '^ ?Container |^SF[:-]'; }

# La API corriendo debe ser del modo pedido (o la demo mentiria).
verificar_modo() {
  local real; real="$(curl -s "$API/salud" || true)"
  if [[ "$real" != *"\"modo\":\"$MODO\""* ]]; then
    echo "La API que corre no esta en modo $MODO (salud: ${real:-sin respuesta})." >&2
    echo "Ejecuta primero: ./montar_laboratorio.sh $MODO" >&2; exit 1
  fi
}

# Resumen de las alertas de ZAP: nombre, riesgo y CWE (del reporte JSON).
resumen_zap() {
  local j=reportes/zap_reporte.json
  echo ">> Alertas de ZAP ($(grep -o '"@version": "[^"]*"' $j | cut -d'"' -f4)), una por linea: nombre | riesgo | CWE de ZAP | instancias"
  paste -d'|' \
    <(grep -E -o '"name": "([^"\\]|\\.)*"' $j | sed -E 's/.*"name": "(.*)"/\1/; s/\\"/"/g') \
    <(grep -E -o '"riskdesc": "[^"]*"' $j | cut -d'"' -f4) \
    <(grep -E -o '"cweid": "[^"]*"' $j | cut -d'"' -f4 | sed 's/^/CWE-/') \
    <(grep -E -o '"count": "[^"]*"' $j | cut -d'"' -f4) \
    | sed 's/|/ | /g'
  [[ -z "$(grep -E -o '"name": "' $j)" ]] && echo "(ZAP no reporto ninguna alerta)" || true
}

case "$DEMO" in
  cabeceras)     # CWE-16: lo que dice la API en sus cabeceras, a la vista
    verificar_modo
    echo ">> curl -si $API/salud"; curl -si "$API/salud" ;;
  errores)       # CWE-209: un id mal escrito
    verificar_modo
    echo ">> curl -si $API/alumnos/abc"; curl -si "$API/alumnos/abc"; echo ;;
  nmap)          # Descubrimiento: que esta expuesto en la red privada
    verificar_modo
    echo ">> 1) Puertos y servicios (1-10000) del objetivo \"api\""
    herramienta nmap -sV -p 1-10000 api
    echo; echo ">> 2) Que hay detras del 9090 (script http-title pidiendo /debug/pprof/)"
    herramienta nmap -sV -p 9090 --script http-title --script-args 'http-title.url=/debug/pprof/' api ;;
  zap)           # ZAP: contrato OpenAPI + un id mal escrito, analisis pasivo
    verificar_modo
    echo ">> ZAP: importa openapi.yaml, pide /alumnos/abc y analiza todo (pasivo)"
    herramienta zap zap.sh -cmd -autorun /zap/plan.yaml | grep -E "started|finished|generated|Automation plan"
    echo; resumen_zap
    echo; echo ">> Reportes completos en reportes/zap_reporte.html y reportes/zap_reporte.json" ;;
  dependencias)  # CWE-1395: govulncheck y osv-scanner sobre el codigo del modo pedido
    echo ">> govulncheck sobre /fuente/$MODO (alcanzabilidad por grafo de llamadas)"
    herramienta sca sh -c "cd /fuente/$MODO && grep yaml.v2 go.mod && govulncheck -db file:///vulndb ./...; echo \"codigo de salida de govulncheck: \$?\""
    echo; echo ">> osv-scanner sobre /fuente/$MODO/go.mod (base local, sin red)"
    herramienta sca sh -c "cd /fuente/$MODO && osv-scanner scan source --offline -L go.mod; echo \"codigo de salida de osv-scanner: \$?\"" | grep -v -E '^(Starting filesystem|End status)' ;;
  trazas)        # govulncheck con la ruta completa main -> funcion vulnerable
    herramienta sca sh -c "cd /fuente/$MODO && govulncheck -db file:///vulndb -show traces ./..." | sed -n 1,16p || true ;;
  alcanzable)    # presente en go.mod NO es lo mismo que alcanzable
    herramienta sca sin-llamada.sh || true ;;
  bomba)         # impacto real de CWE-1395: un YAML de menos de 1 KiB que cuesta ~1 s
    verificar_modo
    N=7; DOC='a: &a [x,x,x,x,x,x,x,x,x]'; PREV=a
    for ((i=1; i<N; i++)); do
      CUR=$(printf "\\x$(printf %x $((97+i)))")
      DOC+=$'\n'"$CUR: &$CUR [*$PREV,*$PREV,*$PREV,*$PREV,*$PREV,*$PREV,*$PREV,*$PREV,*$PREV]"; PREV=$CUR
    done
    echo ">> YAML de ${#DOC} bytes que se expande a 9^$((N-1)) = $((9**(N-1))) elementos"
    curl -s -o /dev/null -w ">> POST $API/importar -> HTTP %{http_code} en %{time_total} s\n" \
      -X POST --data-binary "$DOC" "$API/importar"
    curl -s -X POST --data-binary "$DOC" "$API/importar"; echo ;;
  *)
    echo "Demos: cabeceras | errores | nmap | zap | dependencias | trazas | alcanzable | bomba"
    echo "Ejemplo: ./demo.sh dependencias seguro   (tras ./montar_laboratorio.sh seguro)" ;;
esac
EOF
```

```bash
cat > limpiar.sh <<'EOF'
#!/usr/bin/env bash
# ============================================================================
#  limpiar.sh  ·  Apaga el laboratorio S18 y borra sus imagenes locales
#  Equivale a "docker compose down --rmi local" con TODOS los perfiles activos
#  (inseguro, seguro y herramientas); sin los perfiles, compose no ve esos
#  servicios y no los borra.
# ============================================================================
set -euo pipefail
cd "$(dirname "$0")"
COMPOSE_PROFILES=inseguro,seguro,herramientas docker compose down --rmi local --remove-orphans
echo ">> La imagen oficial de ZAP no se borra con --rmi local. Si quieres liberar espacio:"
echo "   docker rmi ghcr.io/zaproxy/zaproxy:stable"
EOF
```

```bash
cat > imagenes.sh <<'EOF'
#!/usr/bin/env bash
# ============================================================================
#  imagenes.sh  ·  Lleva las imagenes del laboratorio al aula (sin red)
#  Uso:  ./imagenes.sh construir (en casa, CON red: construye las 4 imagenes y baja ZAP)
#        ./imagenes.sh guardar   (en casa: un .tar por imagen)
#        ./imagenes.sh cargar    (en el aula, SIN red: las carga en Docker)
#  Despues:  ./montar_laboratorio.sh inseguro --sin-construir
#  OJO: un .tar guarda la ARQUITECTURA con que se construyo (arm64 o amd64).
#  Construye y guarda en una maquina de la misma arquitectura que la del aula.
# ============================================================================
set -euo pipefail
cd "$(dirname "$0")"
IMAGENES=(
  lab-s18-api-inseguro
  lab-s18-api-seguro
  lab-s18-nmap
  lab-s18-sca
  ghcr.io/zaproxy/zaproxy:stable
)
case "${1:-ayuda}" in
  construir)
    # Con los tres perfiles activos, compose construye api-inseguro, api-seguro, nmap y sca.
    COMPOSE_PROFILES=inseguro,seguro,herramientas docker compose build
    COMPOSE_PROFILES=herramientas docker compose pull zap ;;
  guardar)
    mkdir -p imagenes
    for img in "${IMAGENES[@]}"; do
      docker image inspect "$img" >/dev/null 2>&1 || { echo "Falta la imagen $img: construyela (README 0.4)" >&2; exit 1; }
      archivo="imagenes/$(echo "$img" | tr '/:' '__').tar"
      docker save -o "$archivo" "$img"
      echo "$(du -h "$archivo" | cut -f1)  $archivo"
    done ;;
  cargar)
    for archivo in imagenes/*.tar; do docker load -i "$archivo"; done ;;
  *) echo "Uso: $0 construir|guardar|cargar" >&2; exit 1 ;;
esac
EOF
```

**Paso 12 · archivos de apoyo y permisos.**

```bash
cat > .gitignore <<'EOF'
.DS_Store
# Reportes generados por las herramientas y tarballs de imagenes: no se versionan
reportes/*
!reportes/.gitkeep
imagenes/
EOF
```

```bash
cat > .dockerignore <<'EOF'
.DS_Store
reportes/
EOF
```

```bash
touch reportes/.gitkeep
chmod +x montar_laboratorio.sh demo.sh limpiar.sh imagenes.sh herramientas/sca/sin-llamada.sh
```

**Paso 13 · construir, encender y verificar.**

```bash
./imagenes.sh construir                      # unos minutos la primera vez (descarga y compila)
./montar_laboratorio.sh inseguro --sin-construir
./demo.sh cabeceras                          # debe mostrar "Server: escuela-api/1.4.2 ..."
```

Debe verse lo de 0.3. Si aparece `port is already allocated`, mira la Parte 5.

## 0.6 ZIP para repartir

Para quien no quiera teclear los doce pasos: un ZIP con todo, incluida `vendor/` (sin `.git`, sin `.DS_Store`, sin reportes ni `.tar`):

```bash
cd ..
zip -r S18_laboratorio.zip s18-escaneo-zap-nmap-dependencias -x '*.DS_Store' '*/imagenes/*' '*/reportes/zap_*' '*/.git/*'
```

El ZIP **no** lleva las imágenes: quien lo reciba corre `./imagenes.sh construir` con Internet, o `./imagenes.sh cargar` con los `.tar` de 0.4.

## 0.7 Verificación final del montaje

```bash
$ cd api && gofmt -l *.go && go vet -mod=vendor ./... && go test -mod=vendor -count=1 -v .
--- PASS: TestSalud_EnLosDosModos (0.00s)
--- PASS: TestAlumno_ValidoYNoExistente (0.00s)
--- PASS: TestImportar_YAMLNormalFuncionaEnLosDosModos (0.00s)
--- PASS: TestImportar_CuerpoMayorA64KiBDa413 (0.00s)
--- PASS: TestInicio_EsHTMLEnLosDosModos (0.00s)
--- PASS: TestCWE16_Seguro_LaPaginaHTMLTambienLlevaLasCabeceras (0.00s)
--- PASS: TestCWE16_Inseguro_SinCabecerasDeSeguridadYServerVerboso (0.00s)
--- PASS: TestCWE16_Seguro_TieneLasCabecerasYNoRevelaLaVersion (0.00s)
--- PASS: TestCWE16_PanelDeDepuracion_SoloEscuchaEnLoopbackEnSeguro (0.00s)
--- PASS: TestCWE209_Inseguro_FiltraConsultaConexionYTraza (0.00s)
--- PASS: TestCWE209_Seguro_MensajeGenericoConIncidente (0.00s)
--- PASS: TestCWE209_Seguro_CadaIncidenteEsDistinto (0.00s)
--- PASS: TestCWE1395_ElComportamientoDependeDeLaVersionDeLaBiblioteca (0.10s)
--- PASS: TestCWE1395_Seguro_RechazoSinDetalleInterno (0.00s)
ok  	escuela/lab	0.678s
```

(`gofmt -l *.go` no imprime nada: ningún archivo necesita formato. Se excluye `vendor/`, que no es código nuestro.) Las **mismas** pruebas corren de nuevo dentro de cada construcción de imagen (`RUN go test`), una vez con la dependencia vulnerable y otra con la corregida: la de CWE-1395 comprueba que la biblioteca **instalada** se comporta como dice su versión.

---

# Parte 1 · Encuadre (0–8 min)

> 🎯 Un escáner **no inventa** vulnerabilidades: mira la aplicación desde afuera, como lo haría un atacante, y compara lo que ve con una lista de problemas conocidos. Cada herramienta mira **una capa distinta**. Hoy usamos tres y las cruzamos: **Nmap** pregunta "¿qué está abierto?", **ZAP** pregunta "¿cómo responde la aplicación?" y el **análisis de dependencias** pregunta "¿con qué piezas ajenas está construida?". Ninguna ve lo que ve la otra, y por eso no se sustituyen.

### Vocabulario en un minuto

| Palabra | Qué es, en simple |
| --- | --- |
| **Superficie de ataque** | Todo lo que un atacante puede tocar: puertos, rutas, cabeceras, bibliotecas |
| **Nmap** | Escáner de **red**: dice qué puertos están abiertos y qué servicio contesta en cada uno |
| **DAST** (ZAP) | Prueba la aplicación **en ejecución**, desde afuera. No lee tu código |
| **SCA** (análisis de composición) | Revisa las **dependencias**: qué bibliotecas usas, en qué versión y si tienen avisos |
| **Alcanzable** | El aviso afecta una función que **tu código sí llama**. No alcanzable: la biblioteca la trae, pero tú nunca la usas |
| **Hallazgo** | Un problema que reporta una herramienta. **No** es lo mismo que una vulnerabilidad confirmada |
| **Falso positivo** | Una alerta que, **en tu contexto**, no es un riesgo real. Hay que argumentarlo, no solo ignorarlo |
| **Priorizar** | Ordenar los hallazgos por riesgo real: qué tan expuesto, qué tan fácil, qué tanto daño |
| **GO-xxxx / CVE-xxxx** | Identificadores de un aviso: GO-xxxx es de la base de Go; CVE-xxxx es el nombre público internacional |

### Mapa minuto a minuto (2 horas = 120 min)

| Min | Bloque |
| --- | --- |
| 0–8 | Encuadre, recuadro legal (leerlo en voz alta) y vocabulario |
| 8–25 | **B1** Nmap: ¿qué está expuesto? Aparece el puerto 9090 (CWE-16) |
| 25–45 | **B2** ZAP: cabeceras faltantes (CWE-16) y error verboso (CWE-209) |
| 45–52 | **B3** La causa raíz en el código: `cabeceras`, `errorInterno`, `direccionPanel` |
| 52–57 | Receso |
| 57–77 | **B4** Dependencias: `govulncheck` y `osv-scanner` encuentran CWE-1395 |
| 77–85 | **B5** "Presente" no es "alcanzable" y el impacto real (el YAML de 235 bytes) |
| 85–100 | **B6** El arreglo: la API en `seguro` y el re-escaneo con las tres herramientas |
| 100–112 | Trabajo en parejas: matriz de hallazgos y priorización |
| 112–117 | Ticket de salida |
| 117–120 | Tarea |

**Si el tiempo se aprieta, se recorta en este orden:** (1) el receso baja a 3 min; (2) B5 "bomba" la hace solo el docente (3 min); (3) B3 se lee en 3 min en lugar de 7; (4) el trabajo en parejas pasa a ser tarea. **B1, B2, B4 y B6 no se recortan:** son las tres herramientas y el re-escaneo, que es la evidencia de BC-5.

---

# Parte 2 · Bloques de clase (salidas verificadas)

Antes de empezar, la API en modo inseguro:

```bash
./montar_laboratorio.sh inseguro --sin-construir
```

## B1 · Nmap: ¿qué está expuesto? (8–25 min)

Nmap corre en su propio contenedor, en la red privada, y apunta al nombre `api`. Pedimos los puertos del 1 al 10 000 y que averigüe qué servicio contesta (`-sV`).

```bash
$ ./demo.sh nmap
>> 1) Puertos y servicios (1-10000) del objetivo "api"
Starting Nmap 7.95 ( https://nmap.org ) at 2026-12-07 21:05 UTC
Nmap scan report for api (172.26.0.2)
Host is up (0.0000060s latency).
rDNS record for 172.26.0.2: lab-s18-api-inseguro-1.lab-s18_escaneo
Not shown: 9998 closed tcp ports (reset)
PORT     STATE SERVICE VERSION
8080/tcp open  http    Golang net/http server
9090/tcp open  http    Golang net/http server (Go-IPFS json-rpc or InfluxDB API)
1 service unrecognized despite returning data. If you know the service/version, please submit the following fingerprint at https://nmap.org/cgi-bin/submit.cgi?new-service :
MAC Address: 3E:2D:87:4B:57:9E (Unknown)

Service detection performed. Please report any incorrect results at https://nmap.org/submit/ .
Nmap done: 1 IP address (1 host up) scanned in 30.63 seconds

>> 2) Que hay detras del 9090 (script http-title pidiendo /debug/pprof/)
Starting Nmap 7.95 ( https://nmap.org ) at 2026-12-07 21:05 UTC
Nmap scan report for api (172.26.0.2)
Host is up (0.000042s latency).
rDNS record for 172.26.0.2: lab-s18-api-inseguro-1.lab-s18_escaneo

PORT     STATE SERVICE VERSION
9090/tcp open  http    Golang net/http server (Go-IPFS json-rpc or InfluxDB API)
|_http-title: /debug/pprof/
MAC Address: 3E:2D:87:4B:57:9E (Unknown)

Service detection performed. Please report any incorrect results at https://nmap.org/submit/ .
Nmap done: 1 IP address (1 host up) scanned in 10.39 seconds
```

(El script quita las líneas de "huella" `SF:` que Nmap imprime cuando no reconoce un servicio; son ruido para la clase.)

Lo que dice el resultado:

- **8080** abierto: es la API. Se esperaba.
- **9090** abierto: **no se esperaba**. El script de la segunda parte pidió `/debug/pprof/` y el título de la página lo confirma: es el **panel de depuración de Go** (`pprof`). Cualquiera en la red puede pedir la pila de ejecución, perfiles de memoria y la línea de comandos del proceso.
- Nmap dice "Golang net/http server" porque lee la **huella** del servicio. No conoce "tu API", conoce el lenguaje.
- Los otros 9 998 puertos están cerrados (`reset`): no hay nada más.

**Lo que Nmap NO puede decirte:** que el 9090 es un problema. Nmap **descubre**; decidir si es hallazgo es trabajo humano. Aquí sí lo es: es **CWE-16**, un panel de desarrollo olvidado.

> **Pregunta de predicción para B2:** "Nmap vio el servicio, pero no sabe nada de la aplicación. Si ahora una herramienta la analiza **como lo haría un navegador**, ¿qué esperas que diga de las respuestas de la API? Anota dos cosas que crees que va a encontrar."

## B2 · ZAP: cabeceras faltantes y error verboso (25–45 min)

Primero lo que cualquiera ve con `curl`, antes de usar ninguna herramienta:

```bash
$ ./demo.sh cabeceras
>> curl -si http://127.0.0.1:8089/salud
HTTP/1.1 200 OK
Content-Type: application/json
Server: escuela-api/1.4.2 (go1.26; debug=on)
X-Powered-By: Go net/http
Date: Mon, 07 Dec 2026 21:06:00 GMT
Content-Length: 34

{"estado":"ok","modo":"inseguro"}
```

Las líneas `Server` y `X-Powered-By` regalan **el nombre, la versión y la configuración** (`debug=on`). Y no hay ninguna cabecera de protección.

Ahora ZAP. El plan (`zap/plan.yaml`) hace tres cosas: **importa `openapi.yaml`** para conocer las rutas, **pide a mano** la página de inicio y un id mal escrito (`/alumnos/abc`, como haría un usuario torpe o un atacante), y deja que ZAP **analice pasivamente** todas las respuestas. Es un análisis **pasivo**: ZAP no ataca, solo observa y compara.

```bash
$ ./demo.sh zap
>> ZAP: importa openapi.yaml, pide /alumnos/abc y analiza todo (pasivo)
Job openapi started
Job openapi finished, time taken: 00:00:00
Job requestor started
Job requestor finished, time taken: 00:00:00
Job delay started
Job delay finished, time taken: 00:00:05
Job passiveScan-wait started
Job passiveScan-wait finished, time taken: 00:00:00
Job report started
Job report generated report /zap/wrk/zap_reporte.html
Job report finished, time taken: 00:00:00
Job report started
Job report generated report /zap/wrk/zap_reporte.json
Job report finished, time taken: 00:00:00
Automation plan succeeded!

>> Alertas de ZAP (2.17.1), una por linea: nombre | riesgo | CWE de ZAP | instancias
Content Security Policy (CSP) Header Not Set | Medium (High) | CWE-693 | 1
Missing Anti-clickjacking Header | Medium (Medium) | CWE-1021 | 1
Application Error Disclosure | Low (Medium) | CWE-550 | 1
Information Disclosure - Debug Error Messages | Low (Medium) | CWE-1295 | 3
Server Leaks Information via "X-Powered-By" HTTP Response Header Field(s) | Low (Medium) | CWE-497 | 5
Server Leaks Version Information via "Server" HTTP Response Header Field | Low (High) | CWE-497 | 5
X-Content-Type-Options Header Missing | Low (Medium) | CWE-693 | 3

>> Reportes completos en reportes/zap_reporte.html y reportes/zap_reporte.json
```

Cada línea es un hallazgo. La tabla de traducción (de lo que dice ZAP a lo que dice el curso):

| Alerta de ZAP | Riesgo de ZAP | CWE de ZAP | Para el curso |
| --- | --- | --- | --- |
| Content Security Policy (CSP) Header Not Set | Medio | 693 | **CWE-16** (cabecera de protección ausente) |
| Missing Anti-clickjacking Header | Medio | 1021 | **CWE-16** |
| X-Content-Type-Options Header Missing | Bajo | 693 | **CWE-16** |
| Server Leaks Version Information via "Server" | Bajo | 497 | **CWE-16** (banner con versión) |
| Server Leaks Information via "X-Powered-By" | Bajo | 497 | **CWE-16** |
| Application Error Disclosure | Bajo | 550 | **CWE-209** (550 es un hijo de 209) |
| Information Disclosure - Debug Error Messages | Bajo | 1295 | **CWE-209** |

**Dos observaciones honestas sobre ZAP:**

1. **Los niveles de ZAP no son tu prioridad.** ZAP marca la falta de CSP como "Medio" y el error que **filtra la clave de la base de datos** como "Bajo". Para tu sistema, la fuga de la clave pesa más. Por eso hay que **priorizar con contexto** (Parte 3).
2. **ZAP solo exige CSP y anti-clickjacking a las respuestas HTML.** Una API que solo devuelve JSON no se las exige. Por eso la API tiene una página `/` mínima: sin ella, esas dos alertas no aparecerían. Una herramienta **solo reporta lo que se le muestra**.

Ahora, el error que ZAP detectó, tal como lo ve un atacante:

```bash
$ ./demo.sh errores
>> curl -si http://127.0.0.1:8089/alumnos/abc
HTTP/1.1 500 Internal Server Error
Content-Type: application/json
Server: escuela-api/1.4.2 (go1.26; debug=on)
X-Powered-By: Go net/http
Date: Mon, 07 Dec 2026 21:06:00 GMT
...(la traza de la pila continúa; se recortó la salida)
```

La respuesta trae la **consulta SQL** armada con la entrada, la **cadena de conexión con usuario y clave** (`app_escuela:Cl4ve-BD-Lab`, ficticia) y la **traza de la pila** con rutas y líneas del código. Con eso, un atacante ya sabe qué base de datos hay detrás, cómo se llama el usuario y dónde se concatena su entrada: todo lo que necesita para planear el siguiente paso. Eso es **CWE-209**.

> **Pregunta de predicción para B3:** "El error devolvió muchísimo. ¿En qué función del código decide el servidor **cuánto** le cuenta al cliente? ¿Qué debería recibir el cliente y qué debería guardarse solo en el servidor?"

## B3 · La causa raíz en el código (45–52 min)

Los tres hallazgos de B1 y B2 salen de **tres decisiones** en `main.go`. Leerlas en voz alta, de arriba abajo.

**1) CWE-16 (cabeceras): `cabeceras`.** Un middleware envuelve todas las rutas y pone, o no, las cabeceras:

```go
// ================== VERSION INSEGURA (CWE-16) ==================
h.Set("Server", "escuela-api/1.4.2 (go1.26; debug=on)")
h.Set("X-Powered-By", "Go net/http")
```

El seguro pone nueve cabeceras (la CSP lleva `default-src 'none'; frame-ancestors 'none'; form-action 'none'; base-uri 'none'`) y **no** pone `Server` ni `X-Powered-By`.

**2) CWE-16 (panel de depuración): `direccionPanel`.** Una sola cadena decide quién ve el 9090:

```go
return ":9090"            // inseguro: TODAS las interfaces
return "127.0.0.1:9090"   // seguro: solo el propio contenedor
```

`":9090"` significa "todas las interfaces"; `"127.0.0.1:9090"` significa "solo yo mismo". Es la diferencia entre lo que vio Nmap y lo que **no** verá en B6.

**3) CWE-209: `errorInterno`.** Es la función que decide qué ve el cliente:

```go
// inseguro: se devuelve TODO
"error":    "Internal Server Error: " + causa.Error(),
"consulta": "SELECT ... WHERE id = '" + idTexto + "'",
"conexion": cadenaConexion,
"traza":    string(debug.Stack()),

// seguro: un identificador al azar para el cliente; el detalle, a la bitacora
incidente := nuevoIncidente()
log.Printf("incidente=%s id_invalido causa=%v", incidente, causa)
responderJSON(w, estado, map[string]string{"error": "solicitud invalida", "incidente": incidente})
```

El `incidente` es el puente: si Ana llama a soporte con "me salió el error febe6448", soporte busca esa cadena **en la bitácora** y ve el detalle, sin que Ana (ni un atacante) lo haya visto jamás. (Ojo: la bitácora tampoco debe guardar secretos; eso es CWE-532, S22.)

**Las pruebas lo fijan.** `TestCWE209_Seguro_MensajeGenericoConIncidente` prueba cuatro entradas hostiles (`abc`, `1' OR '1'='1`, un byte nulo y un número enorme) y exige que **ninguna** respuesta contenga `strconv`, `SELECT`, `postgres://`, `Cl4ve`, `goroutine`, `main.go` ni `Internal Server Error`.

## Receso (52–57 min)

## B4 · Dependencias: CWE-1395 con `govulncheck` y `osv-scanner` (57–77 min)

Hasta aquí solo mirábamos la API desde afuera. Ahora miramos **de qué está hecha**. `go.mod` dice qué bibliotecas de terceros entran:

```bash
$ grep yaml api/go.mod
require gopkg.in/yaml.v2 v2.2.2
```

El código del proyecto está bien. Pero `/importar` le pasa el cuerpo de la petición a `yaml.Unmarshal`, de esa biblioteca. Dos herramientas distintas, una base de datos de avisos cada una (copiadas al construir la imagen: **sin Internet**):

```bash
$ ./demo.sh dependencias
>> govulncheck sobre /fuente/inseguro (alcanzabilidad por grafo de llamadas)
require gopkg.in/yaml.v2 v2.2.2
=== Symbol Results ===

Vulnerability #1: GO-2022-0956
    Excessive resource consumption in gopkg.in/yaml.v2
  More info: https://pkg.go.dev/vuln/GO-2022-0956
  Module: gopkg.in/yaml.v2
    Found in: gopkg.in/yaml.v2@v2.2.2
    Fixed in: gopkg.in/yaml.v2@v2.2.4
    Example traces found:
      #1: main.go:260:26: lab.decodificarYAML calls yaml.Unmarshal

Vulnerability #2: GO-2021-0061
    Denial of service in gopkg.in/yaml.v2
  More info: https://pkg.go.dev/vuln/GO-2021-0061
  Module: gopkg.in/yaml.v2
    Found in: gopkg.in/yaml.v2@v2.2.2
    Fixed in: gopkg.in/yaml.v2@v2.2.3
    Example traces found:
      #1: main.go:260:26: lab.decodificarYAML calls yaml.Unmarshal

Vulnerability #3: GO-2020-0036
    Excessive resource consumption in YAML parsing in gopkg.in/yaml.v2
  More info: https://pkg.go.dev/vuln/GO-2020-0036
  Module: gopkg.in/yaml.v2
    Found in: gopkg.in/yaml.v2@v2.2.2
    Fixed in: gopkg.in/yaml.v2@v2.2.8
    Example traces found:
      #1: main.go:260:26: lab.decodificarYAML calls yaml.Unmarshal

Your code is affected by 3 vulnerabilities from 1 module.
This scan found no other vulnerabilities in packages you import or modules you
require.
Use '-show verbose' for more details.
codigo de salida de govulncheck: 3

>> osv-scanner sobre /fuente/inseguro/go.mod (base local, sin red)
Scanned /fuente/inseguro/go.mod file and found 2 packages
Loaded Go local db from /cache/osv-scalibr/Go/all.zip

Total 1 package affected by 3 known vulnerabilities (0 Critical, 1 High, 2 Medium, 0 Low, 0 Unknown) from 1 ecosystem.
3 vulnerabilities can be fixed.

+-------------------------------------+------+-----------+------------------+---------+---------------+--------+
| OSV URL                             | CVSS | ECOSYSTEM | PACKAGE          | VERSION | FIXED VERSION | SOURCE |
+-------------------------------------+------+-----------+------------------+---------+---------------+--------+
| https://osv.dev/GO-2020-0036        | 6.5  | Go        | gopkg.in/yaml.v2 | 2.2.2   | 2.2.8         | go.mod |
| https://osv.dev/GHSA-wxc4-f4m6-wwqv |      |           |                  |         |               |        |
| https://osv.dev/GO-2021-0061        | 5.5  | Go        | gopkg.in/yaml.v2 | 2.2.2   | 2.2.3         | go.mod |
| https://osv.dev/GHSA-r88r-gmrh-7j83 |      |           |                  |         |               |        |
| https://osv.dev/GO-2022-0956        | 7.5  | Go        | gopkg.in/yaml.v2 | 2.2.2   | 2.2.4         | go.mod |
| https://osv.dev/GHSA-6q6q-88xp-6f2r |      |           |                  |         |               |        |
+-------------------------------------+------+-----------+------------------+---------+---------------+--------+
codigo de salida de osv-scanner: 1
```

**Cómo leerlo:**

- `govulncheck` (la herramienta oficial del equipo de Go) analiza el **grafo de llamadas**: dice `Example traces found: main.go:260:26: lab.decodificarYAML calls yaml.Unmarshal`. Es decir: **tu código llama a la función vulnerable**. Eso se llama aviso **alcanzable**.
- `Found in: v2.2.2` y `Fixed in: v2.2.4 / v2.2.3 / v2.2.8`: la versión que **corrige los tres** es la **más alta**, v2.2.8 o posterior. Actualizar a medias (v2.2.4) deja dos avisos abiertos.
- `osv-scanner` llega al mismo resultado desde otra base (OSV) y agrega la **gravedad CVSS**: 7.5 (alta), 6.5 y 5.5 (medias). Los identificadores equivalentes que **imprimió la herramienta**: `GO-2022-0956` = `GHSA-6q6q-88xp-6f2r`, `GO-2021-0061` = `GHSA-r88r-gmrh-7j83` y `GO-2020-0036` = `GHSA-wxc4-f4m6-wwqv`.
- Ambos terminan con **código de salida distinto de cero** (3 y 1): en una tubería de CI **eso rompe la construcción**, que es justo lo que se quiere (S21).

Para ver **la ruta completa** desde `main` hasta la función vulnerable:

```bash
$ ./demo.sh trazas
=== Symbol Results ===

Vulnerability #1: GO-2022-0956
    Excessive resource consumption in gopkg.in/yaml.v2
  More info: https://pkg.go.dev/vuln/GO-2022-0956
  Module: gopkg.in/yaml.v2
    Found in: gopkg.in/yaml.v2@v2.2.2
    Fixed in: gopkg.in/yaml.v2@v2.2.4
    Example traces found:
      #1: for function gopkg.in/yaml.v2.Unmarshal
        main @ escuela/lab/main.go:113:30
        Server.ListenAndServe @ stdlib/src/net/http/server.go:3340:16
        Server.Serve @ stdlib/src/net/http/server.go:3444:3
        conn.serve @ stdlib/src/net/http/server.go:2074:36
        serverHandler.ServeHTTP @ stdlib/src/net/http/server.go:3291:19
        HandlerFunc.ServeHTTP @ stdlib/src/net/http/server.go:2266:3
```

La traza se lee de abajo hacia arriba: `yaml.Unmarshal` ← `decodificarYAML` ← `importar` ← el manejador HTTP de Go ← `main`. Esa es la **prueba** de que el aviso aplica: una petición `POST /importar` de cualquier cliente llega hasta el código vulnerable, **sin autenticación**.

> **Pregunta de predicción para B5:** "Si quito de mi código la **única** llamada a `yaml.Unmarshal` pero dejo `yaml.v2 v2.2.2` en `go.mod`, ¿cuántos avisos reportará `govulncheck`? ¿Y `osv-scanner`?"

## B5 · "Presente" no es "alcanzable", y el impacto real (77–85 min)

Se comprueba la predicción. El script hace una **copia** del proyecto (en el contenedor, se destruye al terminar), le quita la única llamada a `yaml.Unmarshal`, deja la dependencia importada y fijada en v2.2.2, y corre las herramientas:

```bash
$ ./demo.sh alcanzable
260:	if err := error(nil); err != nil {
296:var _ = yaml.MapSlice{}

>> govulncheck (alcanzabilidad: llama tu codigo a la funcion vulnerable?)
=== Symbol Results ===

No vulnerabilities found.

Your code is affected by 0 vulnerabilities.
This scan also found 3 vulnerabilities in packages you import and 0
vulnerabilities in modules you require, but your code doesn't appear to call
these vulnerabilities.
Use '-show verbose' for more details.

>> osv-scanner clasico (--no-call-analysis=go): solo coincidencia modulo + version
Total 1 package affected by 3 known vulnerabilities (0 Critical, 1 High, 2 Medium, 0 Low, 0 Unknown) from 1 ecosystem.
| https://osv.dev/GO-2020-0036        | 6.5  | Go        | gopkg.in/yaml.v2 | 2.2.2   | 2.2.8         | go.mod |
| https://osv.dev/GO-2021-0061        | 5.5  | Go        | gopkg.in/yaml.v2 | 2.2.2   | 2.2.3         | go.mod |
| https://osv.dev/GO-2022-0956        | 7.5  | Go        | gopkg.in/yaml.v2 | 2.2.2   | 2.2.4         | go.mod |

>> osv-scanner con analisis de llamadas (lo normal en la v2): oculta lo no alcanzable
Total 0 packages affected by 0 known vulnerabilities (0 Critical, 0 High, 0 Medium, 0 Low, 0 Unknown) from 1 ecosystem.
```

- `govulncheck`: **0 avisos que te afecten**. Encontró 3 en un paquete que importas, pero "tu código no parece llamarlos". Ese es el ruido que **quita** el análisis de alcanzabilidad.
- `osv-scanner` clásico (`--no-call-analysis=go`): sigue reportando **3**, porque solo compara módulo y versión.
- `osv-scanner` normal (v2.5.1) **también** hace análisis de llamadas para Go y oculta lo no alcanzable. Por eso el reporte de arriba da 0. Para ver la lista completa se usa `--all-vulns`.

**La lección para el reporte:** "tiene un aviso" y "me puede atacar" son dos afirmaciones distintas. Un reporte que solo copia la lista de `osv-scanner` clásico **infla** el riesgo; uno que dice cuáles son alcanzables y con qué ruta, **prioriza**. (Cuidado en sentido contrario: "no alcanzable hoy" puede dejar de serlo mañana, si alguien agrega una llamada.)

Y para que el aviso no sea abstracto, el **impacto real**: un YAML de menos de 1 KiB.

```bash
$ ./demo.sh bomba
>> YAML de 235 bytes que se expande a 9^6 = 531441 elementos
>> POST http://127.0.0.1:8089/importar -> HTTP 200 en 1.019718 s
{"claves":7}
```

El documento mide **235 bytes** pero cada nivel repite al anterior nueve veces (`*a,*a,...`): al expandirse son **9⁶ = 531 441 elementos**. La biblioteca vieja los expande todos: **casi un segundo de CPU** de un solo núcleo por petición, de un cuerpo diminuto y sin autenticación. Con tantas peticiones simultáneas como núcleos tenga el servidor, no queda CPU para nadie más. (El `MaxBytesReader` de 64 KiB **no** ayuda: el YAML es minúsculo; el daño está en cómo la biblioteca lo expande.) Es la **A** de la tríada CIA: denegación de servicio.

## B6 · El arreglo y el re-escaneo (85–100 min)

El arreglo de CWE-1395 es **una línea** de `go.mod` (`v2.2.2` a `v2.4.0`) más `go mod vendor`; ya está hecho en `api/deps-seguro/`. Cambiamos de modo (**sin reconstruir**) y repetimos **las mismas** tres herramientas:

```bash
$ ./montar_laboratorio.sh seguro --sin-construir
>> Esperando a que la API responda
>> Salud:
{"estado":"ok","modo":"seguro"}
>> Verificacion de aislamiento (debe decir 127.0.0.1 y NO publicar el 9090):
SERVICE      PORTS
api-seguro   127.0.0.1:8089->8080/tcp
>> El 9090 NO responde desde tu maquina: correcto (solo existe en la red privada).
```

**1) Cabeceras y error (lo que ve `curl`)**

```bash
$ ./demo.sh cabeceras seguro
>> curl -si http://127.0.0.1:8089/salud
HTTP/1.1 200 OK
Cache-Control: no-store
Content-Security-Policy: default-src 'none'; frame-ancestors 'none'; form-action 'none'; base-uri 'none'
Content-Type: application/json
Cross-Origin-Embedder-Policy: require-corp
Cross-Origin-Opener-Policy: same-origin
Cross-Origin-Resource-Policy: same-origin
Permissions-Policy: geolocation=(), camera=(), microphone=()
Referrer-Policy: no-referrer
X-Content-Type-Options: nosniff
X-Frame-Options: DENY
Date: Mon, 07 Dec 2026 21:06:04 GMT
Content-Length: 32

{"estado":"ok","modo":"seguro"}

$ ./demo.sh errores seguro
>> curl -si http://127.0.0.1:8089/alumnos/abc
HTTP/1.1 400 Bad Request
Cache-Control: no-store
Content-Security-Policy: default-src 'none'; frame-ancestors 'none'; form-action 'none'; base-uri 'none'
Content-Type: application/json
Cross-Origin-Embedder-Policy: require-corp
Cross-Origin-Opener-Policy: same-origin
Cross-Origin-Resource-Policy: same-origin
Permissions-Policy: geolocation=(), camera=(), microphone=()
Referrer-Policy: no-referrer
X-Content-Type-Options: nosniff
X-Frame-Options: DENY
Date: Mon, 07 Dec 2026 21:06:04 GMT
Content-Length: 54

{"error":"solicitud invalida","incidente":"febe6448"}
```

**2) Nmap**

```bash
$ ./demo.sh nmap seguro
>> 1) Puertos y servicios (1-10000) del objetivo "api"
Starting Nmap 7.95 ( https://nmap.org ) at 2026-12-07 21:06 UTC
Nmap scan report for api (172.26.0.2)
Host is up (0.0000060s latency).
rDNS record for 172.26.0.2: lab-s18-api-seguro-1.lab-s18_escaneo
Not shown: 9999 closed tcp ports (reset)
PORT     STATE SERVICE VERSION
8080/tcp open  http    Golang net/http server
1 service unrecognized despite returning data. If you know the service/version, please submit the following fingerprint at https://nmap.org/cgi-bin/submit.cgi?new-service :
MAC Address: EA:75:A7:BA:1D:0F (Unknown)

Service detection performed. Please report any incorrect results at https://nmap.org/submit/ .
Nmap done: 1 IP address (1 host up) scanned in 25.58 seconds

>> 2) Que hay detras del 9090 (script http-title pidiendo /debug/pprof/)
Starting Nmap 7.95 ( https://nmap.org ) at 2026-12-07 21:06 UTC
Nmap scan report for api (172.26.0.2)
Host is up (0.000038s latency).
rDNS record for 172.26.0.2: lab-s18-api-seguro-1.lab-s18_escaneo

PORT     STATE  SERVICE    VERSION
9090/tcp closed zeus-admin
MAC Address: EA:75:A7:BA:1D:0F (Unknown)

Service detection performed. Please report any incorrect results at https://nmap.org/submit/ .
Nmap done: 1 IP address (1 host up) scanned in 0.37 seconds
```

El 9090 pasó de `open` a **`closed`**: para Nmap, desde la red, ya no hay nada. El panel sigue existiendo, pero solo dentro del contenedor.

**3) ZAP**

```bash
$ ./demo.sh zap seguro
>> ZAP: importa openapi.yaml, pide /alumnos/abc y analiza todo (pasivo)
Job openapi started
Job openapi finished, time taken: 00:00:00
Job requestor started
Job requestor finished, time taken: 00:00:00
Job delay started
Job delay finished, time taken: 00:00:05
Job passiveScan-wait started
Job passiveScan-wait finished, time taken: 00:00:00
Job report started
Job report generated report /zap/wrk/zap_reporte.html
Job report finished, time taken: 00:00:00
Job report started
Job report generated report /zap/wrk/zap_reporte.json
Job report finished, time taken: 00:00:00
Automation plan succeeded!

>> Alertas de ZAP (2.17.1), una por linea: nombre | riesgo | CWE de ZAP | instancias
(ZAP no reporto ninguna alerta)

>> Reportes completos en reportes/zap_reporte.html y reportes/zap_reporte.json
```

**Cero alertas.** Ojo: la primera versión de la CSP, con solo `default-src 'none'; frame-ancestors 'none'`, **sí** provocó una alerta de ZAP ("CSP: Failure to Define Directive with No Fallback"): `form-action` y `base-uri` **no** heredan de `default-src` y hay que declararlos. Se corrigió **con el re-escaneo**, que es exactamente para lo que sirve: arreglar, volver a medir y comprobar.

**4) Dependencias**

```bash
$ ./demo.sh dependencias seguro
>> govulncheck sobre /fuente/seguro (alcanzabilidad por grafo de llamadas)
require gopkg.in/yaml.v2 v2.4.0
No vulnerabilities found.
codigo de salida de govulncheck: 0

>> osv-scanner sobre /fuente/seguro/go.mod (base local, sin red)
Scanned /fuente/seguro/go.mod file and found 2 packages
Loaded Go local db from /cache/osv-scalibr/Go/all.zip

No issues found
codigo de salida de osv-scanner: 0
```

**5) El impacto, otra vez**

```bash
$ ./demo.sh bomba seguro
>> YAML de 235 bytes que se expande a 9^6 = 531441 elementos
>> POST http://127.0.0.1:8089/importar -> HTTP 400 en 0.002419 s
{"error":"yaml invalido"}
```

El mismo YAML de 235 bytes: de **200 en casi un segundo** a **`400` en milisegundos** ("excessive aliasing", y la API solo responde `yaml invalido`). Misma petición, otra versión de la biblioteca.

### Matriz consolidada de hallazgos (el modelo que se entrega en la tarea)

| ID | Herramienta | Hallazgo | OWASP 2025 | CWE | Severidad de la herramienta | ¿Alcanzable o expuesto? | **Prioridad** |
| --- | --- | --- | --- | --- | --- | --- | --- |
| H1 | govulncheck / osv-scanner | `GO-2022-0956` (CVE-2022-3064) en yaml.v2 v2.2.2 | A03 | 1395 | CVSS 7.5 (alta) | **Sí**: `POST /importar`, sin autenticación | **P1** |
| H2 | govulncheck / osv-scanner | `GO-2020-0036` (CVE-2019-11254) | A03 | 1395 | CVSS 6.5 (media) | **Sí**, misma ruta | **P1** (se cierra con H1) |
| H3 | govulncheck / osv-scanner | `GO-2021-0061` (CVE-2021-4235) | A03 | 1395 | CVSS 5.5 (media) | **Sí**, misma ruta | **P1** (se cierra con H1) |
| H4 | Nmap | Puerto 9090 abierto: panel `pprof` | A02 | 16 (y 489) | Sin calificación (Nmap no califica) | **Sí**: cualquiera en la red, sin autenticación | **P1** |
| H5 | ZAP | Application Error Disclosure + Debug Error Messages | A02 | 209 (ZAP: 550, 1295) | Bajo | **Sí**, y filtra **la clave de la base de datos** | **P1** |
| H6 | ZAP | CSP no definida; sin anti-clickjacking | A02 | 16 (ZAP: 693, 1021) | Medio | Solo la página `/` (HTML); en un JSON casi no aplica | **P3** (se arregla porque cuesta una línea) |
| H7 | ZAP | `Server` y `X-Powered-By` con versión | A02 | 16 (ZAP: 497) | Bajo | Sí, facilita el reconocimiento | **P3** |
| H8 | ZAP | `X-Content-Type-Options` ausente | A02 | 16 (ZAP: 693) | Bajo | Sí, bajo impacto en una API JSON | **P3** |

**Cómo se priorizó (criterio sencillo, defendible):** ¿se puede alcanzar desde afuera **sin credenciales**? (sí en H1 a H5), ¿qué daño hace? (denegación de servicio, **robo de credenciales**, **control de lo que se perfila**), ¿qué tan fácil es? (una petición). Lo que ZAP llamó "Medio" (H6) queda en P3 porque en una API de JSON el riesgo real es bajo; lo que ZAP llamó "Bajo" (H5) sube a P1 porque filtra una credencial. **La herramienta mide; el criterio es tuyo.**

> **Nota sobre CVSS v4.0.** El material del curso pide el vector CVSS v4.0 completo. Esas calificaciones se calculan con la calculadora oficial de FIRST (`first.org/cvss/calculator/4.0`), que **necesita Internet**. En clase se usa la gravedad que **imprime la herramienta** (aquí, `osv-scanner`, con su versión del estándar) y se declara; el cálculo v4.0 de cada hallazgo se hace en casa y es parte de la tarea.

---

# Parte 3 · Trabajo en parejas y ticket de salida (100–117 min)

**Trabajo (12 min).**

1. Con la API en `inseguro`, ejecutar `./demo.sh nmap`, `./demo.sh zap` y `./demo.sh dependencias`. Copiar **una línea de evidencia** por cada herramienta.
2. Llenar la **matriz** (como la de B6) con los 8 hallazgos: herramienta, CWE del curso (traduciendo lo que dice ZAP), alcanzable o no, prioridad P1 a P3 y **una frase** de justificación.
3. Elegir **un** hallazgo que ZAP marque "Medio" y que ustedes **bajarían** a P3 (o uno "Bajo" que subirían a P1), y defender la decisión con un argumento de **arquitectura** (no de "la herramienta dijo").
4. Encender el modo `seguro`, repetir las tres herramientas y completar una tabla **antes y después**.

**Ticket de salida (5 min, media hoja).**

1. ¿Qué capa mira cada herramienta (Nmap, ZAP, `govulncheck`) y qué hallazgo del laboratorio solo pudo encontrar esa y ninguna otra?
2. `govulncheck` reporta 0 avisos en un proyecto cuyo `go.mod` tiene una versión vieja. ¿Es seguro ignorar el `go.mod`? ¿Por qué sí o por qué no?
3. ZAP marcó "Bajo" un error que filtra una clave de base de datos. ¿Qué haces con esa clasificación?

---

# Parte 4 · Tarea (evidencia: "Reporte de ejecución de herramientas con las vulnerabilidades identificadas y priorizadas")

Reporte individual en `docs/s18-escaneo.md`, con los archivos crudos en `evaluaciones/s18/` (así lo pide el proyecto integrador, etiqueta `v0.5.0-vulnerability-scanned`):

1. **Ficha técnica.** Fecha, **versiones exactas** de cada herramienta (`nmap --version`, la versión que imprime el reporte de ZAP, `govulncheck -version`, `osv-scanner --version`), el **comando** de cada una y el **alcance** (solo `127.0.0.1:8089` y la red privada de Docker).
2. **Matriz consolidada de hallazgos.** ID, herramienta, categoría OWASP Top 10:2025, CWE (del curso **y** el que da la herramienta), gravedad y vector CVSS v4.0 calculado en casa (indica la fuente de cada número), alcanzable o expuesto, y prioridad P1 a P3.
3. **Desglose.** Para cada hallazgo P1: evidencia de consola, causa raíz (la línea de código) y **al menos un falso positivo o riesgo sobrevalorado** argumentado con arquitectura.
4. **Plan de remediación verificado.** El arreglo (código Go o `go.mod`) y un **segundo escaneo** que demuestre que el hallazgo desapareció (tabla antes y después, con salidas reales).
5. **Archivos crudos** en `evaluaciones/s18/`: `nmap_scan.txt` (salida de `./demo.sh nmap`), `zap_reporte.html` y `zap_reporte.json` (de `reportes/`), y las salidas de `govulncheck` y `osv-scanner`.
6. **Extra (+10).** Apunta `osv-scanner` al `go.mod` de **tu** proyecto integrador (en tu máquina) y lleva a la matriz lo que encuentre, o prueba si `yaml.v2 v2.2.8` basta para cerrar los tres avisos y mide con la bomba.

> **Regla de oro:** solo se escanea el laboratorio o **tu propio** proyecto en tu máquina. Escanear cualquier otro destino (la escuela, un sitio público, el equipo de un compañero) **anula la tarea** (calificación 0) y se reporta.

## Rúbrica (100 puntos, escala 0–10, mínima aprobatoria 7)

| Criterio | Puntos |
| --- | --- |
| **1. Ejecución de Nmap y ZAP** (comandos reproducibles, salidas reales, ZAP con el plan completo) | 25 |
| **2. Análisis de dependencias** (`govulncheck` y `osv-scanner`; explica "presente" contra "alcanzable") | 20 |
| **3. Priorización** (CVSS con versión declarada, justificación de cada prioridad) | 20 |
| **4. Calidad del reporte y análisis crítico** (ficha, alcance en `127.0.0.1`, prueba de concepto, al menos un falso positivo argumentado) | 15 |
| **5. Remediación y verificación** (código corregido y re-escaneo que muestra el cierre) | 20 |
| **Total** | **100** (+10 extra) |

Verificación de la suma: 25 + 20 + 20 + 15 + 20 = **100**. Calificación final = puntos / 10; mínimo aprobatorio, 70 puntos (7.0).

---

# Parte 5 · Errores frecuentes y qué decir

| Síntoma | Respuesta |
| --- | --- |
| `port is already allocated` (8089) | Otro programa usa el 8089. Cambia **solo** el puerto del anfitrión en el compose (`127.0.0.1:8090:8080`) y la URL de `API` en `demo.sh`. Las herramientas no lo usan: van por la red privada. |
| `curl: (6) Could not resolve host: vuln.go.dev` en el contenedor `sca` | **Correcto**: esa red no tiene Internet a propósito. `govulncheck` usa `-db file:///vulndb` y `osv-scanner` usa `--offline`. |
| `govulncheck` dice "No vulnerabilities found" pero `go.mod` tiene una versión vieja | Mira la línea siguiente: probablemente "found N vulnerabilities in packages you import ... but your code doesn't appear to call these". Es alcanzabilidad (B5), no un fallo. Para verlos: `govulncheck -show verbose`. |
| `osv-scanner` da 0 y el compañero ve 3 | Cambió el modo de análisis: la v2 hace análisis de llamadas para Go y oculta lo no alcanzable. `--no-call-analysis=go` (lista clásica) o `--all-vulns` (todo). |
| `go: inconsistent vendoring` | `vendor/modules.txt` no corresponde con `go.mod`. Rehacer: `go mod tidy && go mod vendor`. Dentro del contenedor ya van `GOFLAGS=-mod=vendor` y `GOPROXY=off`. |
| ZAP: `Unexpected error accessing file /zap/plan.yaml (Is a directory)` | Docker crea una **carpeta** si el archivo que se monta no existía cuando arrancó el compose. Borra la carpeta `zap/plan.yaml` y vuelve a crear el archivo. |
| ZAP reporta menos alertas que el compañero | El análisis pasivo de ZAP es concurrente y con **una** sola petición a veces se le pierde una alerta (se midió: ~1 de cada 8). El plan repite 3 veces las peticiones clave: con eso, 10 de 10 corridas dieron 7 alertas. Si falta una, vuelve a correr `./demo.sh zap`. |
| ZAP no marca CSP ni anti-clickjacking en mi API | Solo se las exige a respuestas **HTML**. Una API pura de JSON no las dispara; ponlas igual (defensa en profundidad). |
| Nmap tarda 30 s | `-sV` interroga a fondo cada puerto abierto. Acota con `-p` (por ejemplo `-p 8080,9090`) o baja la intensidad con `--version-light`. |
| `docker compose down --rmi local` no borró todo | Los servicios tienen **perfiles**: sin ellos, compose no los ve. Usa `./limpiar.sh` (activa todos los perfiles). La imagen de ZAP tiene tag fijo y no se borra con `--rmi local`: `docker rmi ghcr.io/zaproxy/zaproxy:stable`. |
| `exec format error` al correr una imagen cargada con `docker load` | El `.tar` es de otra arquitectura (arm64 contra amd64). Construye y guarda en una máquina de la misma arquitectura que la del aula. |
| `Permission denied` al escribir en `reportes/` (Linux) | ZAP corre con un usuario sin privilegios. `chmod 777 reportes` (es solo para el laboratorio). |
| "Quiero probar Nmap contra la red de la escuela / un sitio público" | **No.** Sin autorización escrita es delito (recuadro legal). Para practicar fuera del laboratorio: tu propia máquina o un entorno cuyo dueño te dé permiso **expreso y por escrito**. |
| "El análisis de dependencias ya está en CI, ¿para qué el manual?" | CI **detecta**; alguien debe **priorizar y decidir**. Una tubería que bloquea por todo termina con alertas silenciadas (error frecuente de la KB). |
| "Una base de datos de avisos de hace meses sirve igual" | No: una instantánea envejece y la herramienta dirá "sin avisos" de fallos nuevos. Reconstruye la imagen `sca` el día del escaneo real. |

# Parte 6 · Reactivos para el 3er Parcial

1. **(Opción múltiple, Comprender)** `govulncheck` imprime "Your code is affected by 0 vulnerabilities. This scan also found 3 vulnerabilities in packages you import ... but your code doesn't appear to call these vulnerabilities". ¿Qué significa? A) La biblioteca no tiene avisos · B) Hay avisos en la dependencia, pero ninguna función vulnerable es **alcanzable** desde tu código · C) `govulncheck` falló al leer `go.mod` · D) Los avisos son falsos positivos y se pueden borrar de la base. **Respuesta: B.**
2. **(Opción múltiple, Analizar)** Nmap muestra `9090/tcp open http Golang net/http server` y el título `/debug/pprof/`. ¿Qué debilidad y qué categoría OWASP 2025? A) CWE-1395, A03 · B) CWE-209, A09 · C) CWE-89, A05 · D) **CWE-16, A02 (configuración: panel de depuración expuesto)**. **Respuesta: D.**
3. **(Opción múltiple, Aplicar)** ZAP marca "Application Error Disclosure" (CWE-550) en un error que devuelve la cadena de conexión y la traza. ¿Cuál es la corrección **correcta** en Go? A) **Devolver al cliente un mensaje genérico con un identificador de incidente y dejar el detalle solo en la bitácora del servidor** · B) Devolver el error en base64 · C) Cambiar el código de estado de 500 a 200 · D) Quitar solo la traza y dejar la consulta SQL. **Respuesta: A.**
4. **(Respuesta corta, Analizar)** Un proyecto tiene `gopkg.in/yaml.v2 v2.2.2` en `go.mod`. `osv-scanner` (modo clásico) reporta 3 avisos y `govulncheck` reporta 0. Explica **por qué difieren** y cuál usarías para priorizar. *Esperado:* `osv-scanner` clásico compara módulo y versión; `govulncheck` analiza el grafo de llamadas y descarta los avisos cuyas funciones el código **nunca llama**. Para **priorizar** se usa la alcanzabilidad (`govulncheck`), sin olvidar que "no alcanzable hoy" puede cambiar si el código cambia.
5. **(Opción múltiple, Recordar)** ¿Qué herramienta de la sesión descubre **qué puertos y servicios** están expuestos? A) ZAP · B) `govulncheck` · C) **Nmap** · D) `gosec`. **Respuesta: C.**
6. **(Opción múltiple, Evaluar)** Un compañero silencia en ZAP la alerta "CSP Header Not Set" con una regla `IGNORE` global "porque nuestra API solo devuelve JSON". ¿Qué es lo más defendible? A) Está bien siempre que la herramienta calle · B) Nunca se debe ignorar nada · C) **Solo es válido si se documenta con un argumento de arquitectura (solo JSON, sin páginas HTML) y se revisa; una exclusión global sin análisis oculta hallazgos reales** · D) Hay que subirlo a crítico. **Respuesta: C.**
7. **(Respuesta corta, Aplicar)** ¿Por qué el escaneo del laboratorio se hace solo contra `127.0.0.1` y el nombre `api` de la red privada de Docker? *Esperado:* escanear sistemas ajenos sin autorización es delito (arts. 211 bis 1 a 211 bis 7 del Código Penal Federal); el laboratorio es propio y confinado, y la red `internal` impide que el escaneo salga aunque haya un error.

# Parte 7 · Enlace con el curso

- **S16 (4.2):** la API de calificaciones con JWT y límite de tasa es el tipo de objetivo que hoy escaneamos. A esa API se le pueden aplicar hoy las tres herramientas (no se hizo en este laboratorio).
- **S17 (4.3):** ese guion dejó pendiente que ZAP y `testssl.sh` reportan "falta HSTS" y "HTTP sin redirección". **La API de hoy habla HTTP plano a propósito** (el foco son los tres CWE), así que ZAP no emite la alerta de HSTS aquí (HSTS solo tiene sentido sobre HTTPS). Apuntar ZAP al HTTPS de S17 (`127.0.0.1`) queda como práctica opcional; no se verificó en este laboratorio.
- **S19 (5.1, pruebas de penetración):** Nmap y ZAP son la fase de **reconocimiento y descubrimiento**. Aquí el alcance es el propio laboratorio; en S19 se formaliza el **alcance y la autorización escrita** antes de tocar cualquier sistema.
- **S20 (5.2, STRIDE):** CWE-209 es **Information Disclosure** y CWE-1395 con la bomba YAML es **Denial of Service**. La matriz de hoy es la materia prima de la matriz de riesgo.
- **S21 (5.3, SAST/DAST y CI):** `govulncheck ./...` y un escaneo ZAP pasivo entran a la tubería. El código de salida distinto de cero (3 y 1) que vimos en B4 es lo que rompe la construcción.
- **S22:** CWE-532 (datos sensibles en bitácoras): el `incidente` de hoy manda el detalle a la bitácora, que **tampoco** debe guardar secretos.
- **Proyecto integrador:** la etiqueta **`v0.5.0-vulnerability-scanned`** exige la carpeta `evaluaciones/s18/` con `zap_reporte.html`, `zap_reporte.json` y `nmap_scan.txt`; que `govulncheck ./...` no muestre avisos **alcanzables**; y un middleware de cabeceras de seguridad (el de hoy sirve de modelo).

---

# Anexo · Demos y limpieza

| Demo | Qué hace |
| --- | --- |
| `./demo.sh cabeceras [modo]` | `curl -si 127.0.0.1:8089/salud`: las cabeceras de la API |
| `./demo.sh errores [modo]` | `curl -si 127.0.0.1:8089/alumnos/abc`: el error con un id mal escrito |
| `./demo.sh nmap [modo]` | Nmap `-sV` sobre los puertos 1–10 000 de `api` y el título del 9090 |
| `./demo.sh zap [modo]` | Plan de ZAP (OpenAPI + peticiones + análisis pasivo) y resumen de alertas |
| `./demo.sh dependencias [modo]` | `govulncheck` y `osv-scanner` sobre el código de ese modo |
| `./demo.sh trazas [modo]` | `govulncheck -show traces`: la ruta desde `main` hasta la función vulnerable |
| `./demo.sh alcanzable` | "Presente en `go.mod`" contra "alcanzable": copia sin la llamada y dos herramientas |
| `./demo.sh bomba [modo]` | `POST` de un YAML de 235 bytes a `127.0.0.1:8089/importar`, con el tiempo |

Cada demo comprueba que la API que corre **es del modo pedido** (si no, se detiene: no mentiría).

```bash
./montar_laboratorio.sh inseguro [--sin-construir]   # o: seguro
./imagenes.sh construir | guardar | cargar           # preparar el aula sin red
./limpiar.sh                                         # limpieza total
```

`./limpiar.sh` equivale a `docker compose down --rmi local` **con los tres perfiles activos** (`inseguro`, `seguro` y `herramientas`); sin los perfiles, compose no ve esos servicios y no borra sus imágenes. Para liberar también la imagen oficial de ZAP: `docker rmi ghcr.io/zaproxy/zaproxy:stable`.

---

# Erratas e inconsistencias detectadas en la base de conocimientos (sin corregir)

Documento revisado: `knowledge base/06-unidad5/5.1-escaneo-de-vulnerabilidades-zap-nmap.md` (y el mapa OWASP/CWE/CVSS). Lo siguiente se **midió** en este laboratorio; no se tocó la base.

1. **Versión de Go.** La KB dice Go 1.26.8. Al verificar, el Go del anfitrión era 1.26.5 y la imagen `golang:1.26` traía **go1.26.11**: una etiqueta `1.26` se mueve con cada parche. Conviene escribir "Go 1.26.x" o fijar el parche en el `Dockerfile`.
2. **Versión de ZAP.** La KB dice ZAP 2.17.0; la imagen `ghcr.io/zaproxy/zaproxy:stable` trajo la **2.17.1**.
3. **Versión de Nmap.** La KB dice Nmap 7.991. El paquete de Debian 13 (trixie) instaló **7.95** (`nmap --version`). No se pudo verificar que exista una 7.991; conviene confirmarlo en `nmap.org`.
4. **Versión de `osv-scanner`.** La KB dice 2.6.0. Con Go 1.26 esa versión **no se instala**: `requires go >= 1.27.0`; también la 2.7.0 y la 2.7.1. La última instalable con Go 1.26 es la **2.5.1**, la que usa el laboratorio.
5. **Versión de `govulncheck`.** La KB dice v1.8.0; el laboratorio fijó **v1.10.0** (la última disponible al construir).
6. **Mensaje de `govulncheck`.** El Error 1 de la KB cita "This vulnerability appears in your dependencies, but is not called by your code". Ese **no** es el texto de v1.10.0; el real es "...your code doesn't appear to call these vulnerabilities" (ver B5).
7. **`osv-scanner` y la alcanzabilidad.** La KB (6.4 y Error 1) presenta el análisis de llamadas como exclusivo de `govulncheck` y a `osv-scanner` como comparador de manifiestos. La v2.5.1 **también** hace análisis de llamadas para Go por omisión y oculta los avisos no alcanzables (`--no-call-analysis=go` da la lista clásica).
8. **Sincronización "automática" de `osv-scanner` (Error 6).** En modo `--offline` **no** se actualiza solo: usa la copia local que se bajó antes. Es la base del laboratorio y la razón de que la instantánea envejezca.
9. **Puerto de ejemplo.** La KB usa `127.0.0.1:8080` como objetivo; ese puerto lo ocupa otro proyecto del equipo del docente. El laboratorio usa **8089**.
10. **Alertas de ZAP y CWE del curso.** La KB (6.3 y 7) habla de "ausencia de cabeceras" y "trazas" como si ZAP las etiquetara CWE-16 y CWE-209. ZAP usa otros números (693, 1021, 497, 550, 1295): hay que **traducir** (ver B2).
11. **Cabeceras en APIs JSON.** La KB pide `Content-Security-Policy` y `X-Frame-Options` en el middleware, pero ZAP **solo** las exige a respuestas HTML; en una API de JSON puro no emite esa alerta (ver B2).
12. **CWE-209 en dos categorías.** El mapa lo lista en A02 y en A06 (ya señalado en el PLAN); aquí se ancló en **A02**, como en la S3.
13. **CVSS v4.0 en clase.** La rúbrica de la KB exige el vector v4.0 de cada hallazgo, pero la calculadora de FIRST necesita Internet y el aula no la tiene. La tarea lo traslada a casa.
14. **Incidente de Trivy (marzo de 2026) y CVE-2024-3094.** Los casos y ejemplos de la KB no se pudieron verificar con el laboratorio (no hay red de consulta). `CVE-2024-3094` (el *backdoor* de `xz`) es un caso de código malicioso embebido (**CWE-506**, a confirmar en el NVD), no de dependencia vulnerable (CWE-1395), aunque el mapa lo pone en la misma fila.
