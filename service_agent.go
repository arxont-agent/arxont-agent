// service_agent.go
//
// Registro del binario como servicio del sistema (systemd en Linux, SCM en
// Windows) mediante github.com/kardianos/service. Las credenciales se persisten
// en el archivo env gestionado (/etc/arxont/env) para auto-arranque sin
// exponer el token en la unidad systemd.
package main

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/kardianos/service"
)

const arxontServiceName = "arxont-agent"

type noopServiceProgram struct{}

func (noopServiceProgram) Start(s service.Service) error { return nil }
func (noopServiceProgram) Stop(s service.Service) error { return nil }

func arxontServiceConfig(env map[string]string) *service.Config {
	return &service.Config{
		Name:        arxontServiceName,
		DisplayName: "ARXONT Agent",
		Description: "Telemetría Green IT / Ley 1931 (SCI) — huella operativa y procesos",
		EnvVars: env,
		Option: service.KeyValue{
			"Restart":               "on-failure",
			"RestartSec":            "5",
			"StartLimitIntervalSec": "60",
			"StartLimitBurst":       "3",
			"WatchdogSec":           "30",
		},
	}
}

func newServiceForInstall(env map[string]string) (service.Service, error) {
	return service.New(noopServiceProgram{}, arxontServiceConfig(env))
}

// agentServiceProgram adapta el ciclo del agente al ciclo de vida del SCM/systemd.
type agentServiceProgram struct {
	run func(ctx context.Context) error
	done chan struct{}
	cancel context.CancelFunc
}

func (p *agentServiceProgram) Start(s service.Service) error {
	ctx, cancel := context.WithCancel(context.Background())
	p.cancel = cancel
	p.done = make(chan struct{})
	go func() {
		defer close(p.done)
		if err := p.run(ctx); err != nil && err != context.Canceled {
			logError("service_run", "ciclo del agente finalizó con error", map[string]any{"error": err.Error()})
		}
	}()
	return nil
}

func (p *agentServiceProgram) Stop(s service.Service) error {
	if p.cancel != nil {
		p.cancel()
	}
	select {
	case <-p.done:
	case <-time.After(45 * time.Second):
		logWarn("service_stop", "timeout esperando cierre limpio del agente", nil)
	}
	return nil
}

func installArxontService(token, ingestURL string) error {
	if token == "" {
		return fmt.Errorf("token vacío: defina ARXONT_TOKEN en el entorno o en el archivo env antes de --install")
	}
	if strings.TrimSpace(ingestURL) == "" {
		return fmt.Errorf("URL de ingesta vacía: defina ARXONT_API_URL o --api-url")
	}
	if err := writeManagedEnvForServiceInstall(token, ingestURL); err != nil {
		return fmt.Errorf("escribir env gestionado: %w", err)
	}
	// Sin ARXONT_TOKEN en EnvVars: la unidad debe leer /etc/arxont/env vía
	// EnvironmentFile= (parcheado en Linux) para no exponer el token en
	// systemctl show.
	s, err := newServiceForInstall(map[string]string{})
	if err != nil {
		return err
	}
	if err := preparePlatformServiceInstall(); err != nil {
		return fmt.Errorf("preparar servicio existente: %w", err)
	}
	if err := s.Install(); err != nil {
		return fmt.Errorf("install: %w", err)
	}
	// patchPlatformService aplica ajustes post-install específicos del SO:
	//   - Linux: parchea la unit systemd para forzar Type=notify, WatchdogSec=30,
	//     Restart=on-failure, RestartSec=5, StartLimitIntervalSec=60,
	//     StartLimitBurst=3. Sin este patch, `kardianos/service` deja Type=simple
	//     y systemd no recibe los notify del agente.
	//   - macOS (darwin): parchea el plist launchd para añadir KeepAlive,
	//     ThrottleInterval, ExitTimeOut, RunAtLoad y rutas de log
	//     (Bloque E #29). kardianos/service en darwin genera un plist
	//     funcional pero sin política de restart configurable.
	//   - Windows: no-op (kardianos/service maneja SCM correctamente).
	if err := patchPlatformService(); err != nil {
		logWarn("service_install", "no se pudo parchear el servicio del SO", map[string]any{"error": err.Error()})
	}
	logInfo("service_install", "servicio registrado en el gestor del sistema", map[string]any{
		"service_name": arxontServiceName,
		"platform":     s.Platform(),
	})
	return nil
}

// startArxontService arranca el servicio ya instalado (systemd/SCM/launchd).
func startArxontService() error {
	s, err := newServiceForInstall(nil)
	if err != nil {
		return err
	}
	if err := startPlatformService(s); err != nil {
		return err
	}
	logInfo("service_install", "servicio arrancado", map[string]any{
		"service_name": arxontServiceName,
		"platform":     s.Platform(),
	})
	return nil
}

func uninstallArxontService() error {
	s, err := newServiceForInstall(map[string]string{})
	if err != nil {
		return err
	}
	_ = service.Control(s, "stop")
	if err := s.Uninstall(); err != nil {
		return fmt.Errorf("uninstall: %w", err)
	}
	logInfo("service_uninstall", "servicio eliminado del gestor del sistema", map[string]any{
		"service_name": arxontServiceName,
	})
	return nil
}

func runUnderServiceManager(run func(ctx context.Context) error) error {
	prg := &agentServiceProgram{run: run}
	s, err := service.New(prg, arxontServiceConfig(nil))
	if err != nil {
		return err
	}
	return s.Run()
}
