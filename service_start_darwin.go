//go:build darwin

// service_start_darwin.go — Arranque launchd idempotente para --install en macOS.
//
// kardianos/service Start() usa launchctl load, que falla con error 5 si el job
// ya está cargado (p. ej. tras patchLaunchdPlist en reinstalación). Aquí usamos
// bootstrap/kickstart y comprobamos active count antes de reportar error.
package main

import (
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/kardianos/service"
)

const darwinLaunchdDomain = "system/" + arxontLaunchdServiceLabel

// preparePlatformServiceInstall descarga un plist previo para permitir reinstalar
// sin el error "Init already exists" de kardianos/service.
func preparePlatformServiceInstall() error {
	if _, err := os.Stat(arxontLaunchdPlistPath); err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	bootoutDarwinLaunchdService()
	return os.Remove(arxontLaunchdPlistPath)
}

func startPlatformService(_ service.Service) error {
	return startDarwinLaunchdService()
}

func bootoutDarwinLaunchdService() {
	_ = exec.Command("launchctl", "bootout", darwinLaunchdDomain).Run()
	_ = exec.Command("launchctl", "unload", arxontLaunchdPlistPath).Run()
}

// startDarwinLaunchdService asegura que system/arxont-agent tenga al menos un
// proceso activo. Es idempotente: no falla si el servicio ya está en marcha.
func startDarwinLaunchdService() error {
	if n, err := darwinLaunchdActiveCount(); err == nil && n >= 1 {
		return nil
	}
	if err := ensureDarwinLaunchdLoaded(); err != nil {
		return err
	}
	if err := exec.Command("launchctl", "kickstart", "-k", darwinLaunchdDomain).Run(); err != nil {
		return fmt.Errorf("launchctl kickstart: %w", err)
	}
	time.Sleep(500 * time.Millisecond)
	n, err := darwinLaunchdActiveCount()
	if err != nil {
		return fmt.Errorf("comprobar launchd tras kickstart: %w", err)
	}
	if n < 1 {
		return fmt.Errorf("launchd sin proceso activo tras kickstart (active count=%d)", n)
	}
	return nil
}

func ensureDarwinLaunchdLoaded() error {
	if _, err := exec.Command("launchctl", "print", darwinLaunchdDomain).CombinedOutput(); err == nil {
		return nil
	}
	_ = exec.Command("launchctl", "enable", darwinLaunchdDomain).Run()
	if err := exec.Command("launchctl", "bootstrap", "system", arxontLaunchdPlistPath).Run(); err != nil {
		if errLoad := exec.Command("launchctl", "load", arxontLaunchdPlistPath).Run(); errLoad != nil {
			return fmt.Errorf("launchctl bootstrap: %w; load: %w", err, errLoad)
		}
	}
	return nil
}

func darwinLaunchdActiveCount() (int, error) {
	out, err := exec.Command("launchctl", "print", darwinLaunchdDomain).CombinedOutput()
	if err != nil {
		return 0, err
	}
	return parseLaunchdActiveCount(string(out))
}

func parseLaunchdActiveCount(out string) (int, error) {
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "active count = ") {
			continue
		}
		raw := strings.TrimSpace(strings.TrimPrefix(line, "active count = "))
		n, err := strconv.Atoi(raw)
		if err != nil {
			return 0, fmt.Errorf("parse active count %q: %w", raw, err)
		}
		return n, nil
	}
	return 0, fmt.Errorf("active count no encontrado en launchctl print")
}
