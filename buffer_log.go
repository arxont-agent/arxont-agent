// buffer_log.go — campos estructurados comunes para logs del buffer (SIEM / Green IT).
package main

func bufferLogFields(bufferPath, bufferMode string, extra map[string]any) map[string]any {
	out := map[string]any{
		"component":   "buffer",
		"buffer_path": bufferPath,
		"buffer_mode": bufferMode,
	}
	for k, v := range extra {
		if v == nil {
			continue
		}
		out[k] = v
	}
	return out
}
