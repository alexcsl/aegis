package main

import "testing"

func TestIsLoopback(t *testing.T) {
	for addr, want := range map[string]bool{
		"127.0.0.1:8080":                  true,
		"127.0.0.2:8080":                  true,
		"localhost:8080":                  true,
		"[::1]:8080":                      true,
		":8080":                           false,
		"0.0.0.0:8080":                    false,
		"[::]:8080":                       false,
		"10.0.0.1:8080":                   false,
		"127.0.0.1.attacker.example:8080": false,
		"localhost.attacker.example:8080": false,
		"127.0.0.1":                       false,
	} {
		if got := isLoopback(addr); got != want {
			t.Errorf("isLoopback(%q) = %v, want %v", addr, got, want)
		}
	}
}
