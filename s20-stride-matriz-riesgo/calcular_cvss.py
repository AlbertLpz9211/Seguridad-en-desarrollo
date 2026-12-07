#!/usr/bin/env python3
# ============================================================================
#  calcular_cvss.py  ·  Calculadora CVSS v3.1 (solo biblioteca estandar)
#  Laboratorio S20 · Seguridad en Desarrollo de Software · DSING007
# ----------------------------------------------------------------------------
#  Implementa las formulas de la especificacion CVSS v3.1 de FIRST (seccion 7 y
#  apendice A). NO consulta Internet. Es didactico: corre solo en tu maquina.
#  Uso:
#     python3 calcular_cvss.py                 # puntua los hallazgos del laboratorio
#     python3 calcular_cvss.py "CVSS:3.1/AV:N/AC:L/..."   # puntua un vector
#     python3 calcular_cvss.py --autoprueba    # comprueba la calculadora con vectores publicos
# ============================================================================
import math
import sys

# Pesos de cada metrica base (tabla de la especificacion 3.1).
AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
AC = {"L": 0.77, "H": 0.44}
UI = {"N": 0.85, "R": 0.62}
CIA = {"H": 0.56, "L": 0.22, "N": 0.0}
PR_U = {"N": 0.85, "L": 0.62, "H": 0.27}   # Scope Unchanged
PR_C = {"N": 0.85, "L": 0.68, "H": 0.50}   # Scope Changed


def roundup(x):
    """Redondeo hacia arriba a 1 decimal (apendice A de CVSS 3.1, version sin errores de coma flotante)."""
    entero = round(x * 100000)
    if entero % 10000 == 0:
        return entero / 100000.0
    return (math.floor(entero / 10000) + 1) / 10.0


def parsear(vector):
    """Convierte 'CVSS:3.1/AV:N/...' en un diccionario y exige las 8 metricas base."""
    partes = vector.strip().split("/")
    if partes[0] != "CVSS:3.1":
        raise ValueError("el vector debe empezar con CVSS:3.1")
    m = dict(p.split(":") for p in partes[1:])
    for k in ("AV", "AC", "PR", "UI", "S", "C", "I", "A"):
        if k not in m:
            raise ValueError("falta la metrica " + k)
    return m


def puntaje(vector):
    """Devuelve (puntaje base, severidad) de un vector CVSS v3.1."""
    m = parsear(vector)
    cambia = m["S"] == "C"
    pr = (PR_C if cambia else PR_U)[m["PR"]]
    iss = 1 - (1 - CIA[m["C"]]) * (1 - CIA[m["I"]]) * (1 - CIA[m["A"]])
    if cambia:
        impacto = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    else:
        impacto = 6.42 * iss
    explotab = 8.22 * AV[m["AV"]] * AC[m["AC"]] * pr * UI[m["UI"]]
    if impacto <= 0:
        base = 0.0
    elif cambia:
        base = roundup(min(1.08 * (impacto + explotab), 10))
    else:
        base = roundup(min(impacto + explotab, 10))
    if base == 0:
        sev = "Ninguna"
    elif base < 4:
        sev = "Baja"
    elif base < 7:
        sev = "Media"
    elif base < 9:
        sev = "Alta"
    else:
        sev = "Critica"
    return base, sev


# Hallazgos del laboratorio (el mismo orden que matriz_riesgo.py).
HALLAZGOS = [
    ("H1", "CWE-502 cookie de sesion deserializada sin firma (rol admin)", "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N"),
    ("H2", "CWE-117 lineas falsas en la bitacora", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N"),
    ("H3", "CWE-778 fallos de autorizacion sin registro", "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N"),
    ("H4", "CWE-502 decodificacion sin limite de tamano", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L"),
]

# Vectores con puntaje publicado (ejemplos conocidos de la especificacion/NVD).
REFERENCIA = [
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),
    ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
]


def autoprueba():
    ok = True
    for v, esperado in REFERENCIA:
        got, _ = puntaje(v)
        marca = "OK " if got == esperado else "MAL"
        ok &= got == esperado
        print(f"{marca} {v}  calculado={got}  publicado={esperado}")
    return ok


if __name__ == "__main__":
    if "--autoprueba" in sys.argv:
        sys.exit(0 if autoprueba() else 1)
    if len(sys.argv) > 1:
        b, s = puntaje(sys.argv[1])
        print(f"{b}  {s}")
        sys.exit(0)
    print("CVSS v3.1 - hallazgos del laboratorio S20")
    for hid, nombre, vec in HALLAZGOS:
        b, s = puntaje(vec)
        print(f"{hid}  {b:>4}  {s:<7}  {vec}\n      {nombre}")
