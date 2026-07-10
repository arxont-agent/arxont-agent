package main

import (
	"strings"
	"testing"
	"time"
)

func TestFormatHostNotMonitoredLog_Excedente(t *testing.T) {
	msg, fields := formatHostNotMonitoredLog(30*time.Minute, "host_excedente")
	if !strings.Contains(msg, "30m") {
		t.Fatalf("msg=%q want 30m", msg)
	}
	if fields["reason"] != "host_excedente" {
		t.Fatalf("reason=%v", fields["reason"])
	}
}

func TestFormatHostNotMonitoredLog_TrialVencido(t *testing.T) {
	msg, _ := formatHostNotMonitoredLog(60*time.Minute, "trial_vencido")
	if !strings.Contains(msg, "1h") {
		t.Fatalf("msg=%q want 1h", msg)
	}
}

func TestFormatHostNotMonitoredLog_OrgSuspendida(t *testing.T) {
	msg, _ := formatHostNotMonitoredLog(2*time.Hour, "org_suspendida")
	if !strings.Contains(msg, "2h") {
		t.Fatalf("msg=%q want 2h", msg)
	}
}
