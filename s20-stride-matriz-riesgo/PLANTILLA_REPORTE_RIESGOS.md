# Reporte de riesgos identificados y plan de mitigación

**Evidencia:** "Reporte de riesgos identificados y plan de mitigación correspondiente" · **Criterio:** BC-4 (Análisis de riesgos y STRIDE)
**Materia:** Seguridad en Desarrollo de Software (DSING007) · Universidad Nueva Galicia · Grupo IDSE4A
**Entrega sugerida:** `docs/seguridad/reporte-stride-riesgos.md` en tu repositorio. Si trabajan en parejas, escriban ambos nombres.

> Instrucciones: copia este archivo, borra los textos entre `<...>` y llena cada sección. Las filas marcadas **EJEMPLO** salen del laboratorio S20; sustitúyelas por las de tu aplicación (o conserva el laboratorio como aplicación analizada, pero entonces agrega al menos 3 amenazas propias que no sean H1 a H4). **Ningún número se escribe sin haberlo calculado:** el CVSS sale de un script y la matriz se verifica a mano.

| Dato | Valor |
| --- | --- |
| Alumno(s) | <nombre completo> |
| Aplicación analizada | <nombre, versión o commit> |
| Fecha del análisis | <AAAA-MM-DD> |
| Alcance | <qué componentes entran y cuáles no> |
| Entorno de prueba | <solo 127.0.0.1 o red privada de Docker> |

---

## 1. Diagrama de flujo de datos (DFD)

### 1.1 Nivel 0 (contexto)

```txt
<dibuja o pega aquí: entidades externas, UN proceso (el sistema) y los flujos con su nombre>
```

### 1.2 Nivel 1 (subsistemas)

```txt
<dibuja o pega aquí. Usa estos símbolos y numera todo>
  [EE1]  entidad externa        (P1)  proceso        ={DS1}=  almacén de datos
  --DF1-->  flujo de datos      ::::::  frontera de confianza (TB1, TB2, ...)
```

**Inventario (mínimo 3 fronteras de confianza):**

| Id | Tipo | Nombre | Descripción |
| --- | --- | --- | --- |
| EE1 | Entidad externa | **EJEMPLO** Alumno | Usuario con rol `alumno` que llega por HTTP |
| P1 | Proceso | **EJEMPLO** API (login) | Valida credenciales y emite la cookie de sesión |
| DS1 | Almacén | **EJEMPLO** Bitácora | Salida estándar del contenedor |
| DF1 | Flujo | **EJEMPLO** Cookie de sesión | EE1 a P2 en cada petición |
| TB1 | Frontera | **EJEMPLO** Cliente / API | Todo lo que cruza `127.0.0.1:8091` es no confiable |
| TB2 | Frontera | <...> | <...> |
| TB3 | Frontera | <...> | <...> |

---

## 2. Tabla STRIDE por elemento

Reglas de correspondencia (base de conocimientos 5.2, sección 6.4): entidad externa = S, R · proceso = S, T, R, I, D, E · almacén = T, R (si es bitácora), I, D · flujo = T, I, D. **No** asignes una letra a un elemento al que no le aplica (por ejemplo, Spoofing a un almacén).

Debe haber **al menos 6 amenazas** y **las seis letras** representadas.

| Id | Elemento | Letra | Amenaza (mecánica concreta del ataque) | Activo afectado | CWE | Hallazgo |
| --- | --- | :---: | --- | --- | --- | --- |
| A1 | **EJEMPLO** DF1 Cookie | T | Cambiar el rol de la cookie a `admin`: el servidor la deserializa sin verificar firma | Autorización | CWE-502 | H1 |
| A2 | <elemento> | S | <...> | <...> | <...> | <...> |
| A3 | <elemento> | R | <...> | <...> | <...> | <...> |
| A4 | <elemento> | I | <...> | <...> | <...> | <...> |
| A5 | <elemento> | D | <...> | <...> | <...> | <...> |
| A6 | <elemento> | E | <...> | <...> | <...> | <...> |

---

## 3. Matriz de riesgo

### 3.1 Escala declarada (cópiala y no la cambies a media tabla)

Escala de 5 niveles de NIST SP 800-30 Rev. 1, como en la base de conocimientos 5.2 (sección 6.5). Riesgo = Probabilidad (P) × Impacto (I).

| Nivel | Valor | Probabilidad (resumen) | Impacto (resumen) |
| --- | :---: | --- | --- |
| Muy Bajo | 1 | Requiere acceso físico o condiciones casi imposibles | Imperceptible |
| Bajo | 2 | Requiere interacción del usuario y herramientas especiales | Degradación cosmética |
| Medio | 3 | Herramientas públicas y cuenta de usuario estándar | Interrupción o fuga menor |
| Alto | 4 | Remota, automatizable y sin privilegios previos | Compromiso masivo de cuentas o servicios críticos |
| Muy Alto | 5 | Trivial, sin autenticación ni interacción | Destrucción catastrófica o responsabilidad penal |

| Zona | Rango de P × I | Qué se hace |
| --- | :---: | --- |
| Muy Bajo | 1 a 3 | Monitoreo rutinario / aceptar |
| Bajo | 4 a 5 | Mitigar según disponibilidad |
| Medio | 6 a 9 | Mitigación planificada en el siguiente sprint |
| Alto | 10 a 15 | Mitigación obligatoria antes del despliegue |
| Crítico | 16 a 25 | Bloquea el despliegue |

### 3.2 Hallazgos puntuados

CVSS: escribe el **vector completo** y el puntaje que imprime tu calculadora (`python3 calcular_cvss.py "<vector>"`, versión 3.1; si usas 4.0, cita la calculadora oficial de FIRST y anéxale una captura). Justifica cada valor de P e I en una frase.

| Hallazgo | P | I | P × I | Zona | Vector CVSS completo | Puntaje | Justificación de P e I |
| --- | :---: | :---: | :---: | --- | --- | :---: | --- |
| **EJEMPLO** H1 CWE-502 | 3 | 4 | 12 | Alto | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N` | 8.1 | P=3: requiere una cuenta estándar. I=4: cualquier alumno lee y altera datos de todos |
| <H2> | <1 a 5> | <1 a 5> | <cuenta> | <zona> | <vector> | <script> | <...> |

### 3.3 Verificación de la aritmética

Pega la salida de tu verificación (por ejemplo `python3 matriz_riesgo.py` adaptado a tus hallazgos) y confirma que **cada P × I coincide con tu cuenta a mano**:

```txt
<salida real del script>
```

### 3.4 Mapa de calor (opcional, +valor de claridad)

```txt
<marca cada hallazgo con su Id en la celda (P, I) de una rejilla 5x5>
```

---

## 4. Plan de mitigación

Estrategia: **Mitigar**, **Evitar**, **Transferir** o **Aceptar**. Un riesgo Alto o Crítico **no se acepta** sin un formato firmado por quien tenga autoridad (sección 5).

| Hallazgo | Estrategia | Control concreto en Go (primitiva o función) | Responsable | Fecha compromiso | Riesgo residual (P × I y zona) | Cómo se verifica |
| --- | --- | --- | --- | --- | --- | --- |
| **EJEMPLO** H1 CWE-502 | Mitigar | `hmac.New(sha256.New, clave)` sobre la cookie, `hmac.Equal`, tipos cerrados al decodificar, lista de roles | <nombre> | <AAAA-MM-DD> | 1 × 4 = 4, Bajo | Prueba `TestTabla_CWE502_Seguro_RechazaAlteraciones` en verde |
| <H2> | <...> | <...> | <...> | <...> | <...> | <...> |

**Decisión sobre cada hallazgo** (una línea): <por qué esa estrategia y no otra; qué riesgo queda y por qué es tolerable>.

---

## 5. Aceptación de riesgo residual (solo si aplica)

| Hallazgo | Riesgo residual | Justificación de negocio | Quién acepta | Fecha de revisión (máximo 6 meses) |
| --- | --- | --- | --- | --- |
| <...> | <...> | <...> | <...> | <...> |

---

## 6. Evidencia ejecutada

- [ ] Salida real de `./demo.sh forjar`, `./demo.sh log-forging` y `./demo.sh denegaciones` en `MODO=inseguro` y en `MODO=seguro`.
- [ ] Salida real de `./demo.sh pruebas`.
- [ ] Salida real de `python3 calcular_cvss.py` y del script de la matriz.
- [ ] Todo se hizo en `127.0.0.1` o en la red privada de Docker.

## 7. Referencias

<las que uses, con su versión: STRIDE (Microsoft/Shostack), NIST SP 800-30 Rev. 1, CVSS, OWASP Top 10:2025, CWE>
