//go:build linux

package main

import (
	"strings"
	"testing"
)

const kardianosSampleUnit = `[Unit]
Description=Telemetría Green IT
ConditionFileIsExecutable=/usr/local/bin/arxont-agent

[Service]
StartLimitInterval=5
StartLimitBurst=10
ExecStart=/usr/local/bin/arxont-agent
Restart=always
RestartSec=120
EnvironmentFile=-/etc/sysconfig/arxont-agent
Environment=ARXONT_TOKEN=secret

[Install]
WantedBy=multi-user.target
`

func TestPatchSystemdUnitTransformsKardianosTemplate(t *testing.T) {
	lines := strings.Split(strings.TrimSuffix(kardianosSampleUnit, "\n"), "\n")
	out, meta := transformSystemdUnitLines(lines)
	out = insertMissingSystemdUnitLines(out, meta)
	joined := strings.Join(out, "\n")

	for _, want := range []string{
		"Type=notify",
		"WatchdogSec=30",
		"Restart=on-failure",
		"RestartSec=5",
		"StartLimitIntervalSec=60",
		"StartLimitBurst=3",
		"EnvironmentFile=/etc/arxont/env",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("falta %q en unidad parcheada:\n%s", want, joined)
		}
	}
	for _, absent := range []string{
		"Type=simple",
		"Restart=always",
		"RestartSec=120",
		"StartLimitInterval=5",
		"StartLimitBurst=10",
		"Environment=ARXONT_TOKEN=secret",
	} {
		if strings.Contains(joined, absent) {
			t.Fatalf("no debería quedar %q en unidad parcheada:\n%s", absent, joined)
		}
	}
}
