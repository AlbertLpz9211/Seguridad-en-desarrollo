package main

import "testing"

func TestLuhn(t *testing.T) {
	casos := map[string]bool{
		"4111111111111111": true,
		"5500005555555559": true,
		"4111111111111112": false,
		"1234567890123456": false,
	}
	for numero, esperado := range casos {
		if luhn(numero) != esperado {
			t.Errorf("luhn(%s) = %v, se esperaba %v", numero, luhn(numero), esperado)
		}
	}
}

func TestEnmascarar(t *testing.T) {
	casos := map[string]string{
		"4111111111111111":    "**** **** **** 1111",
		"4111 1111 1111 1234": "**** **** **** 1234",
		"12":                  "****",
	}
	for entrada, esperado := range casos {
		if obtenido := enmascarar(entrada); obtenido != esperado {
			t.Errorf("enmascarar(%q) = %q, se esperaba %q", entrada, obtenido, esperado)
		}
	}
}

func TestValidarRechazaDatosMalos(t *testing.T) {
	buena := SolicitudCobro{
		Titular: "Ana Ramirez", NumeroTarjeta: "4111111111111111",
		MesExpira: 8, AnioExpira: 2029, CVV: "123", Monto: 250.50, Concepto: "curso",
	}
	if msj := validar(buena); msj != "" {
		t.Fatalf("la solicitud buena fue rechazada: %s", msj)
	}
	mala := buena
	mala.CVV = "12"
	if validar(mala) == "" {
		t.Error("un cvv de dos digitos deberia rechazarse")
	}
	mala = buena
	mala.Monto = 0
	if validar(mala) == "" {
		t.Error("un monto de cero deberia rechazarse")
	}
}
