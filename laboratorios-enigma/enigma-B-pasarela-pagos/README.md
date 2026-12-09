# Laboratorio B — Pasarela de pagos

**Seguridad en Desarrollo de Software (DSING007) · IDSE4A · Universidad Nueva Galicia**

API en Go que recibe solicitudes de cobro con tarjeta, las valida y devuelve un comprobante.

**Tu trabajo:** montar el servicio, leer el código de `api/main.go` y determinar **qué vulnerabilidad contiene y a qué CWE corresponde**. Hay **una sola** vulnerabilidad introducida a propósito.

> **Aviso de uso.** Código deliberadamente vulnerable, solo para esta práctica. El servicio se publica únicamente en `127.0.0.1`. No lo expongas a la red y **no uses números de tarjeta reales**: usa los de prueba que aparecen abajo.

---

## 1. Requisitos

| Requisito | Comprobación |
|---|---|
| Docker con `compose` v2 | `docker compose version` |
| `curl` | `curl --version` |
| Conexión a Internet **la primera vez** (descarga las imágenes base) | — |
| Puerto `8093` libre en tu máquina | `lsof -i :8093` (macOS/Linux) · `netstat -ano \| findstr 8093` (Windows) |

No necesitas tener Go instalado: la compilación y las pruebas corren dentro del contenedor.

## 2. Montaje

### macOS y Linux

```bash
cd enigma-B-pasarela-pagos
chmod +x montar_laboratorio.sh
./montar_laboratorio.sh
```

### Windows (PowerShell)

```powershell
cd enigma-B-pasarela-pagos
docker compose up -d --build
```

## 3. Comprobación de que quedó bien montado

```bash
curl http://127.0.0.1:8093/salud
```

Respuesta esperada:

```json
{"estado":"arriba","servicio":"pasarela-pagos"}
```

Y el puerto debe aparecer **solo** en `127.0.0.1`:

```bash
docker compose ps --format "table {{.Service}}\t{{.Ports}}"
```

```
SERVICE   PORTS
api       127.0.0.1:8093->8080/tcp
```

## 4. Endpoints disponibles

Todos los endpoints de `/api` exigen el encabezado `X-Clave-Comercio`.

| Método | Ruta | Cuerpo / encabezados |
|---|---|---|
| `GET` | `/salud` | — |
| `POST` | `/api/cobros` | `X-Clave-Comercio` + JSON de cobro |
| `GET` | `/api/cobros` | `X-Clave-Comercio` |

**Clave de comercio del laboratorio:** `clave-de-laboratorio-no-usar-fuera`
(definida en `docker-compose.yml`, variable `CLAVE_COMERCIO`).

Campos del JSON de cobro: `titular`, `numero_tarjeta`, `mes_expira`, `anio_expira`, `cvv`, `monto`, `concepto`.

**Tarjetas de prueba** (números públicos de pruebas, sin titular real):

| Número | Resultado esperado |
|---|---|
| `4111111111111111` | válida |
| `5500005555555559` | válida |
| `1234567890123456` | rechazada por la validación |

Ejemplos:

```bash
CLAVE="clave-de-laboratorio-no-usar-fuera"

curl -X POST http://127.0.0.1:8093/api/cobros \
  -H "Content-Type: application/json" \
  -H "X-Clave-Comercio: $CLAVE" \
  -d '{"titular":"Ana Ramirez Soto","numero_tarjeta":"4111111111111111","mes_expira":8,"anio_expira":2029,"cvv":"731","monto":1850.00,"concepto":"Inscripcion"}'

curl -H "X-Clave-Comercio: $CLAVE" http://127.0.0.1:8093/api/cobros
```

En PowerShell, sustituye `$CLAVE` por el valor literal entre comillas.

## 5. Archivos del laboratorio

```
enigma-B-pasarela-pagos/
├── README.md               este archivo
├── docker-compose.yml      servicio: api
├── montar_laboratorio.sh   montaje y verificación
└── api/
    ├── Dockerfile          construcción en dos etapas (corre go test)
    ├── go.mod              sin dependencias externas
    ├── main.go             código de la API
    └── main_test.go        pruebas de la API
```

## 6. Ver registros y reiniciar

```bash
docker compose logs api             # registros del servicio
docker compose logs -f api          # seguirlos en vivo
docker compose restart api
```

## 7. Desmontaje

```bash
docker compose down --rmi local
```

Compruébalo con `docker ps` y `docker images`.

## 8. Si algo falla

| Síntoma | Qué hacer |
|---|---|
| `port is already allocated` | Otro proceso usa el 8093. Libéralo o cambia el puerto en `docker-compose.yml` (lado izquierdo: `127.0.0.1:NUEVO:8080`). |
| `401 clave de comercio invalida` | Falta o está mal escrito el encabezado `X-Clave-Comercio`. |
| `400 numero de tarjeta invalido` | Usa una de las tarjetas de prueba de la tabla. |
| `Cannot connect to the Docker daemon` | Docker Desktop no está en marcha. |
| La construcción se detiene en `go test` | Un fallo real: pega la salida completa en la entrega. |
| Cambié el código y no veo el cambio | `docker compose up -d --build`. |
