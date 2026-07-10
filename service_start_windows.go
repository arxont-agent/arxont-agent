//go:build windows

package main

import "github.com/kardianos/service"

func startPlatformService(s service.Service) error {
	return service.Control(s, "start")
}

func preparePlatformServiceInstall() error { return nil }
