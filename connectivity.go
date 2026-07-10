package main

import (
	"context"
	"net/http"
	"time"
)

// checkConnectivity hace un HEAD al endpoint de ingest para verificar conectividad
// antes del primer ciclo. No bloquea el arranque — solo loguea el resultado.
//
// Usa httpClient (no http.DefaultClient) para respetar: TLS 1.2+, proxy del
// entorno, CA bundle corporativa (ARXONT_CA_BUNDLE) y User-Agent identificable.
// Antes este preflight bypaseaba toda esa configuración y daba falsos positivos
// en redes con SSL Inspection.
func checkConnectivity(ctx context.Context, ingestURL string) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, ingestURL, nil)
	if err != nil {
		logWarn("connectivity_check_failed", "preflight de conectividad falló — el agente intentará enviar igualmente", map[string]any{
			"event": "connectivity_check_failed",
			"url":   ingestURL,
			"error": err.Error(),
		})
		return
	}
	req.Header.Set("User-Agent", userAgentString())
	resp, err := httpClient.Do(req)
	if err != nil || resp == nil || resp.StatusCode >= 500 {
		logWarn("connectivity_check_failed", "preflight de conectividad falló — el agente intentará enviar igualmente", map[string]any{
			"event": "connectivity_check_failed",
			"url":   ingestURL,
			"error": errString(err),
		})
		if resp != nil {
			_ = resp.Body.Close()
		}
		return
	}
	_ = resp.Body.Close()
	logInfo("connectivity_check_ok", "conectividad verificada", map[string]any{
		"event": "connectivity_check_ok",
	})
}
