# Laboratorio C — Expedientes de una clínica

**Seguridad en Desarrollo de Software (DSING007) · IDSE4A · Universidad Nueva Galicia**

API en Go con inicio de sesión, token firmado y roles, que entrega expedientes médicos y citas.

**Tu trabajo:** montar el servicio, leer el código de `api/main.go` y determinar **qué vulnerabilidad contiene y a qué CWE corresponde**. Hay **una sola** vulnerabilidad introducida a propósito.

> **Aviso de uso.** Código deliberadamente vulnerable, solo para esta práctica. Los expedientes son inventados. El servicio se publica únicamente en `127.0.0.1`. No lo expongas a la red y no uses sus credenciales fuera del laboratorio.

---

## 1. Requisitos

| Requisito | Comprobación |
|---|---|
| Docker con `compose` v2 | `docker compose version` |
| `curl` | `curl --version` |
| Conexión a Internet **la primera vez** (descarga las imágenes base) | — |
| Puerto `8094` libre en tu máquina | `lsof -i :8094` (macOS/Linux) · `netstat -ano \| findstr 8094` (Windows) |

No necesitas tener Go instalado: la compilación y las pruebas corren dentro del contenedor.

## 2. Montaje

### macOS y Linux

```bash
cd enigma-C-clinica-expedientes
chmod +x montar_laboratorio.sh
./montar_laboratorio.sh
```

### Windows (PowerShell)

```powershell
cd enigma-C-clinica-expedientes
docker compose up -d --build
```

## 3. Comprobación de que quedó bien montado

```bash
curl http://127.0.0.1:8094/salud
```

Respuesta esperada:

```json
{"estado":"arriba","servicio":"clinica-expedientes"}
```

Y el puerto debe aparecer **solo** en `127.0.0.1`:

```bash
docker compose ps --format "table {{.Service}}\t{{.Ports}}"
```

```
SERVICE   PORTS
api       127.0.0.1:8094->8080/tcp
```

## 4. Cuentas del laboratorio

| Usuario | Clave | Rol | Paciente |
|---|---|---|---|
| `ana.ramirez` | `Primavera2026!` | paciente | 1001 |
| `luis.mendoza` | `Cafe#Tarde77` | paciente | 1002 |
| `dra.navarro` | `Estetoscopio$12` | medico | — |
| `mesa.control` | `Ventanilla-04` | recepcion | — |

## 5. Endpoints disponibles

| Método | Ruta | Requiere |
|---|---|---|
| `GET` | `/salud` | — |
| `POST` | `/api/sesion` | JSON: `usuario`, `clave` |
| `GET` | `/api/perfil` | `Authorization: Bearer <token>` |
| `GET` | `/api/expedientes` | `Authorization: Bearer <token>` |
| `GET` | `/api/expedientes/{id}` | `Authorization: Bearer <token>` |
| `GET` | `/api/citas` | `Authorization: Bearer <token>` |

Los expedientes de ejemplo llevan los identificadores `5001`, `5002`, `5003` y `5004`; las citas, `7001`, `7002` y `7003`. El token vence a los 30 minutos.

### Cómo iniciar sesión y usar el token

```bash
BASE=http://127.0.0.1:8094

TOKEN=$(curl -s -X POST $BASE/api/sesion \
  -H "Content-Type: application/json" \
  -d '{"usuario":"luis.mendoza","clave":"Cafe#Tarde77"}' \
  | sed -n 's/.*"token":"\([^"]*\)".*/\1/p')

curl -H "Authorization: Bearer $TOKEN" $BASE/api/perfil
curl -H "Authorization: Bearer $TOKEN" $BASE/api/expedientes
curl -H "Authorization: Bearer $TOKEN" $BASE/api/expedientes/5002
curl -H "Authorization: Bearer $TOKEN" $BASE/api/citas
```

### En Windows (PowerShell)

```powershell
$base = "http://127.0.0.1:8094"
$sesion = Invoke-RestMethod -Method Post -Uri "$base/api/sesion" `
  -ContentType "application/json" `
  -Body '{"usuario":"luis.mendoza","clave":"Cafe#Tarde77"}'
$encabezados = @{ Authorization = "Bearer $($sesion.token)" }

Invoke-RestMethod -Uri "$base/api/perfil"      -Headers $encabezados
Invoke-RestMethod -Uri "$base/api/expedientes" -Headers $encabezados
```

## 6. Archivos del laboratorio

```
enigma-C-clinica-expedientes/
├── README.md               este archivo
├── docker-compose.yml      servicio: api
├── montar_laboratorio.sh   montaje y verificación
└── api/
    ├── Dockerfile          construcción en dos etapas (corre go test)
    ├── go.mod              sin dependencias externas
    ├── main.go             código de la API
    └── main_test.go        pruebas de la API
```

## 7. Ver registros y reiniciar

```bash
docker compose logs -f api
docker compose restart api
```

## 8. Desmontaje

```bash
docker compose down --rmi local
```

Compruébalo con `docker ps` y `docker images`.

## 9. Si algo falla

| Síntoma | Qué hacer |
|---|---|
| `port is already allocated` | Otro proceso usa el 8094. Libéralo o cambia el puerto en `docker-compose.yml` (lado izquierdo: `127.0.0.1:NUEVO:8080`). |
| `TOKEN` sale vacío | Revisa usuario y clave (respeta mayúsculas y signos) y que el servicio responda en `/salud`. |
| `401 token invalido o vencido` | Pasaron más de 30 minutos: vuelve a iniciar sesión. |
| `Cannot connect to the Docker daemon` | Docker Desktop no está en marcha. |
| La construcción se detiene en `go test` | Un fallo real: pega la salida completa en la entrega. |
| Cambié el código y no veo el cambio | `docker compose up -d --build`. |
