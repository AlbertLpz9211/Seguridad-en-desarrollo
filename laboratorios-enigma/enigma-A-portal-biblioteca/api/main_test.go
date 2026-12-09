package main

import "testing"

func TestOrdenPermitido(t *testing.T) {
	casos := []struct {
		entrada  string
		esperado string
	}{
		{"titulo", "titulo"},
		{"anio", "anio"},
		{"", "titulo"},
		{"ejemplares", "titulo"},
	}
	for _, c := range casos {
		orden := c.entrada
		if orden != "titulo" && orden != "anio" {
			orden = "titulo"
		}
		if orden != c.esperado {
			t.Errorf("orden %q: se obtuvo %q, se esperaba %q", c.entrada, orden, c.esperado)
		}
	}
}
