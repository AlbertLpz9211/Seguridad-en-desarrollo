# Laboratorios enigma — identificar la vulnerabilidad

**Seguridad en Desarrollo de Software (DSING007) · IDSE4A · Universidad Nueva Galicia**
**Docente:** Alberto López García

Tres laboratorios independientes. Cada uno es una API en Go que funciona y que contiene **una sola** vulnerabilidad introducida a propósito, tomada de los CWE vistos en clase. El código **no lleva comentarios ni pistas**.

## Qué tienes que hacer

1. Montar el laboratorio siguiendo su `README.md` (son instrucciones de montaje, nada más).
2. Comprobar que el servicio responde en `/salud`.
3. Leer el código de `api/main.go` y usar los endpoints para entender qué hace.
4. Determinar, para cada laboratorio:
   - **Qué vulnerabilidad** tiene y **a qué CWE** corresponde (número y nombre).
   - **En qué archivo y línea** está la causa raíz.
   - **A qué categoría de OWASP Top 10:2025** pertenece.
   - **Cómo se corrige** (la corrección concreta en ese código, no la teoría).
   - **Qué impacto** tiene sobre confidencialidad, integridad y disponibilidad.

## Los tres laboratorios

| Laboratorio | Servicio | Puerto | Pila |
|---|---|---|---|
| [A](enigma-A-portal-biblioteca/README.md) | Portal de biblioteca: catálogo y préstamos | `127.0.0.1:8092` | Go + PostgreSQL + Docker |
| [B](enigma-B-pasarela-pagos/README.md) | Pasarela de pagos: cobros con tarjeta | `127.0.0.1:8093` | Go + Docker |
| [C](enigma-C-clinica-expedientes/README.md) | Clínica: expedientes y citas con sesión y roles | `127.0.0.1:8094` | Go + Docker |

Los tres puertos son distintos: puedes tener los tres montados a la vez.

## Reglas

- **No hay dos laboratorios con el mismo CWE.** Cada uno es uno distinto.
- La vulnerabilidad está en el **código de la aplicación**, no en el `Dockerfile`, el `docker-compose.yml` ni el guion de montaje. Esos están escritos de forma segura a propósito.
- Las pruebas que vienen en `main_test.go` pasan en verde: **no revelan la vulnerabilidad**, solo comprueban que el servicio funciona.
- Los tres servicios se publican **solo en `127.0.0.1`**. No cambies eso.

## Aviso de uso

Código deliberadamente vulnerable con fines didácticos. Se monta en tu propia máquina, sin exponerlo a ninguna red, y se desmonta al terminar (`docker compose down`). Las credenciales, claves y números de tarjeta de los laboratorios son de prueba: no sirven ni se deben usar fuera de aquí. Probar estas técnicas sobre sistemas ajenos sin autorización escrita es delito (Código Penal Federal, artículos 211 bis 1 a 211 bis 7).
