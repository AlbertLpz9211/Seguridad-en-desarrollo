#!/usr/bin/env python3
# ============================================================================
#  matriz_riesgo.py  ·  Matriz 5x5 de riesgo (NIST SP 800-30 Rev. 1) del S20
#  Solo biblioteca estandar. Recalcula probabilidad x impacto, asigna la zona
#  y VERIFICA la aritmetica con aserciones: si una cuenta no cuadra, falla.
#  Uso: python3 matriz_riesgo.py
# ============================================================================

# Zonas declaradas en la base de conocimientos 5.2 (seccion 6.5).
ZONAS = [(1, 3, "Muy Bajo"), (4, 5, "Bajo"), (6, 9, "Medio"), (10, 15, "Alto"), (16, 25, "Critico")]


def zona(v):
    for lo, hi, nombre in ZONAS:
        if lo <= v <= hi:
            return nombre
    raise ValueError(v)


# (id, letra STRIDE, CWE, P inherente, I inherente, P residual, I residual)
H = [
    ("H1", "T", "CWE-502 sesion sin firma", 3, 4, 1, 4),
    ("H2", "R", "CWE-117 bitacora falsificable", 4, 2, 1, 2),
    ("H3", "R", "CWE-778 fallos sin registro", 3, 3, 2, 3),
    ("H4", "T/D", "CWE-502 sin limite de tamano", 4, 2, 1, 2),
]

# Resultados esperados escritos A MANO en el README (producto de la cuenta de cabeza).
A_MANO = {"H1": (12, "Alto", 4, "Bajo"), "H2": (8, "Medio", 2, "Muy Bajo"),
          "H3": (9, "Medio", 6, "Medio"), "H4": (8, "Medio", 2, "Muy Bajo")}

print("Matriz 5x5: cada celda es Probabilidad x Impacto (filas = Impacto, columnas = Probabilidad)")
print("        P=1  P=2  P=3  P=4  P=5")
for i in range(5, 0, -1):
    print(f"I={i}   " + "  ".join(f"{p * i:>3}" for p in range(1, 6)))
print()
print("Zonas: " + " | ".join(f"{lo}-{hi} {n}" for lo, hi, n in ZONAS))
print()
print("id  STRIDE  P x I = inherente  zona      -> residual  zona       hallazgo")
for hid, letra, nombre, p, i, pr, ir in H:
    inh, res = p * i, pr * ir
    esperado = A_MANO[hid]
    assert (inh, zona(inh), res, zona(res)) == esperado, f"{hid}: {(inh, zona(inh), res, zona(res))} != {esperado}"
    print(f"{hid}  {letra:<6}  {p} x {i} = {inh:>2}          {zona(inh):<9} -> {pr} x {ir} = {res:>2}  {zona(res):<9}  {nombre}")
print()
print("Aritmetica verificada contra los valores calculados a mano: OK")
