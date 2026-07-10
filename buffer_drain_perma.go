package main

import (
	"strconv"
	"strings"
)

// bufferDrainPermaErrorMaxAttempts es el número de rechazos HTTP 400/422
// consecutivos de la misma entrada antes de descartarla del buffer (P1).
const bufferDrainPermaErrorMaxAttempts = 3

// drainSendPayload envía un payload en drain aplicando la política perma-error:
// tras N rechazos 400/422 consecutivos del mismo UUID, descarta la entrada
// (retorna nil) y emite buffer_drain_perma_error. Debe invocarse con b.mu held.
func (b *localBuffer) drainSendPayload(sendFn func([]byte) error, payload []byte) error {
	if b.permaFailByUUID == nil {
		b.permaFailByUUID = make(map[string]int)
	}
	uuid := ingestRequestIDFromJSON(payload)
	err := sendFn(payload)
	if err == nil {
		if uuid != "" {
			delete(b.permaFailByUUID, uuid)
		}
		return nil
	}
	status, ok := parseHTTPStatusFromDrainError(err)
	if !ok || !isDrainPermaHTTPStatus(status) {
		return err
	}
	if uuid == "" {
		return err
	}
	b.permaFailByUUID[uuid]++
	attempts := b.permaFailByUUID[uuid]
	if attempts < bufferDrainPermaErrorMaxAttempts {
		return err
	}
	delete(b.permaFailByUUID, uuid)
	logWarn("buffer_drain_perma_error", "descartando snapshot tras rechazos HTTP 400/422 consecutivos", bufferLogFields(b.logPathForFields(), b.bufferModeLocked(), map[string]any{
		"uuid":     uuid,
		"attempts": attempts,
		"status":   status,
		"error":    err.Error(),
	}))
	return nil
}

func isDrainPermaHTTPStatus(status int) bool {
	return status == 400 || status == 422
}

func parseHTTPStatusFromDrainError(err error) (int, bool) {
	if err == nil {
		return 0, false
	}
	msg := err.Error()
	if !strings.HasPrefix(msg, "status=") {
		return 0, false
	}
	rest := strings.TrimPrefix(msg, "status=")
	end := strings.IndexByte(rest, ' ')
	if end < 0 {
		end = len(rest)
	}
	n, parseErr := strconv.Atoi(rest[:end])
	if parseErr != nil {
		return 0, false
	}
	return n, true
}
