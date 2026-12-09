# Laboratorio A — Portal de biblioteca

**Seguridad en Desarrollo de Software (DSING007) · IDSE4A · Universidad Nueva Galicia**

API en Go con base de datos PostgreSQL para consultar un catálogo de libros y registrar préstamos.

**Tu trabajo:** montar el servicio, leer el código de `api/main.go` y determinar **qué vulnerabilidad contiene y a qué CWE corresponde**. Hay **una sola** vulnerabilidad introducida a propósito.

> **Aviso de uso.** Código deliberadamente vulnerable, solo para esta práctica. El servicio se publica únicamente en `127.0.0.1`. No lo expongas a la red, no lo subas a un servidor y no uses sus credenciales fuera del laboratorio.

---

## 1. Requisitos

| Requisito | Comprobación |
|---|---|
| Docker con `compose` v2 | `docker compose version` |
| `curl` | `curl --version` |
| Conexión a Internet **la primera vez** (descarga las imágenes base) | — |
| Puerto `8092` libre en tu máquina | `lsof -i :8092` (macOS/Linux) · `netstat -ano \| findstr 8092` (Windows) |

No necesitas tener Go instalado: la compilación y las pruebas corren dentro del contenedor.

## 2. Montaje

### macOS y Linux

```bash
cd enigma-A-portal-biblioteca
chmod +x montar_laboratorio.sh
./montar_laboratorio.sh
```

### Windows (PowerShell)

```powershell
cd enigma-A-portal-biblioteca
docker compose up -d --build
```

El guion construye la imagen (corriendo `go test` como parte de la construcción), levanta PostgreSQL, espera a que la API responda y muestra los puertos publicados.

## 3. Comprobación de que quedó bien montado

```bash
curl http://127.0.0.1:8092/salud
```

Respuesta esperada:

```json
{"estado":"arriba","servicio":"portal-biblioteca"}
```

Y los puertos deben aparecer **solo** en `127.0.0.1`:

```bash
docker compose ps --format "table {{.Service}}\t{{.Ports}}"
```

```
SERVICE   PORTS
api       127.0.0.1:8092->8080/tcp
base      5432/tcp
```

## 4. Endpoints disponibles

| Método | Ruta | Parámetros |
|---|---|---|
| `GET` | `/salud` | — |
| `GET` | `/api/libros` | `autor` (texto, opcional) · `orden` (`titulo` o `anio`, opcional) |
| `GET` | `/api/libros/{id}` | `id` numérico |
| `POST` | `/api/prestamos` | JSON: `libro_id` (número), `lector` (texto) |
| `GET` | `/api/prestamos` | — |

Ejemplos:

```bash
curl "http://127.0.0.1:8092/api/libros"
curl "http://127.0.0.1:8092/api/libros?autor=Rulfo"
curl "http://127.0.0.1:8092/api/libros?orden=anio"
curl "http://127.0.0.1:8092/api/libros/3"

curl -X POST http://127.0.0.1:8092/api/prestamos \
  -H "Content-Type: application/json" \
  -d '{"libro_id":5,"lector":"ana.ramirez"}'

curl "http://127.0.0.1:8092/api/prestamos"
```

## 5. Base de datos

El esquema y los datos de ejemplo están en `inicializar.sql` (tablas `libros`, `prestamos` y `personal`). Si quieres consultarla directamente:

```bash
docker compose exec base psql -U biblioteca -d biblioteca -c "\dt"
```

## 6. Archivos del laboratorio

```
enigma-A-portal-biblioteca/
├── README.md               este archivo
├── docker-compose.yml      servicios: api + base
├── inicializar.sql         esquema y datos de ejemplo
├── montar_laboratorio.sh   montaje y verificación
└── api/
    ├── Dockerfile          construcción en dos etapas (corre go test)
    ├── go.mod / go.sum
    ├── vendor/             dependencias incluidas (no requiere red para compilar Go)
    ├── main.go             código de la API
    └── main_test.go        pruebas de la API
```

## 7. Ver registros y reiniciar

```bash
docker compose logs -f api          # registros del servicio
docker compose restart api          # reiniciar solo la API
```

## 8. Desmontaje

```bash
docker compose down -v --rmi local
```

Esto detiene los contenedores y borra la imagen y el volumen de la base de datos. Compruébalo con `docker ps` y `docker images`.

## 9. Si algo falla

| Síntoma | Qué hacer |
|---|---|
| `port is already allocated` | Otro proceso usa el 8092. Libéralo o cambia el puerto en `docker-compose.yml` (lado izquierdo: `127.0.0.1:NUEVO:8080`). |
| `{"estado":"sin base"}` | PostgreSQL aún no terminó de arrancar. Espera 10 s y repite. |
| `Cannot connect to the Docker daemon` | Docker Desktop no está en marcha. |
| La construcción se detiene en `go test` | Un fallo real: pega la salida completa en la entrega. |
| Cambié el código y no veo el cambio | `docker compose up -d --build` (la imagen hay que reconstruirla). |
