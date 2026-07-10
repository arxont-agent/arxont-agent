// auth.go
//
// Resolución de credenciales y URL de ingesta desde flags y entorno, sin archivos
// JSON/YAML obligatorios para el arranque inicial (instalación zero-friction).
// La clave de ingesta sigue enviándose como cabecera X-Arxont-Key hacia el backend.
package main

import (
	"bufio"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// resolveAPIToken obtiene el token de ingesta con prioridad:
//  0. systemd LoadCredential= ($CREDENTIALS_DIRECTORY/arxont_token) — Bloque F #13.
//  1. --env-file / ARXONT_ENV_FILE.
//  2. fichero gestionado (/etc/arxont/env o equivalente).
//  3. ARXONT_TOKEN / ARXONT_KEY en el entorno.
//  4. .env en el directorio de trabajo.
//
// La fuente 0 (systemd credential) es la MÁS SEGURA: el token vive en
// tmpfs efímero solo visible para el proceso del servicio, no aparece
// en `systemctl show` ni en `journalctl`. Si no está configurada, el
// agente cae transparente a las fuentes tradicionales (100 % backward-
// compatible).
//
// No se acepta token por argumentos CLI (evita exposición en ps/logs).
func resolveAPIToken(envFileOverride string) (string, error) {
	// Bloque F #13: systemd LoadCredential= primero (fuente más segura).
	if v, err := resolveTokenFromSystemdCredential(); err != nil {
		return "", err
	} else if v != "" {
		return v, nil
	}
	if p := strings.TrimSpace(envFileOverride); p != "" {
		if v, err := readEnvValueFromFile(p, "ARXONT_TOKEN"); err != nil {
			return "", err
		} else if v != "" {
			return v, nil
		}
		if v, err := readEnvValueFromFile(p, "ARXONT_KEY"); err != nil {
			return "", err
		} else if v != "" {
			return v, nil
		}
	}
	if p := arxontManagedEnvFilePath(); p != "" {
		if v, err := readEnvValueFromFile(p, "ARXONT_TOKEN"); err != nil {
			return "", err
		} else if v != "" {
			return v, nil
		}
		if v, err := readEnvValueFromFile(p, "ARXONT_KEY"); err != nil {
			return "", err
		} else if v != "" {
			return v, nil
		}
	}
	if v := strings.TrimSpace(os.Getenv("ARXONT_TOKEN")); v != "" {
		return v, nil
	}
	if v := strings.TrimSpace(os.Getenv("ARXONT_KEY")); v != "" {
		return v, nil
	}
	if v, err := readEnvValueFromDotEnv("ARXONT_TOKEN"); err != nil {
		return "", err
	} else if v != "" {
		return v, nil
	}
	if v, err := readEnvValueFromDotEnv("ARXONT_KEY"); err != nil {
		return "", err
	} else if v != "" {
		return v, nil
	}
	return "", errors.New("defina ARXONT_TOKEN (o ARXONT_KEY) en el entorno o en el archivo env gestionado (/etc/arxont/env)")
}

// resolveIngestURL construye la URL absoluta de POST /api/ingest.
// Prioridad: -ingest-url (URL completa), --api-url / ARXONT_API_URL (base o ruta
// completa), ARXONT_INGEST_URL, entradas en .env, y por último cadena vacía para
// que el llamador aplique defaultIngestURL.
func resolveIngestURL(flagIngestURL, flagAPIURL string) (string, error) {
	if v := strings.TrimSpace(flagIngestURL); v != "" {
		return v, nil
	}
	if v := strings.TrimSpace(flagAPIURL); v != "" {
		return normalizeBaseURLToIngest(v), nil
	}
	if v := strings.TrimSpace(os.Getenv("ARXONT_INGEST_URL")); v != "" {
		return v, nil
	}
	if v := strings.TrimSpace(os.Getenv("ARXONT_API_URL")); v != "" {
		return normalizeBaseURLToIngest(v), nil
	}
	if p := arxontManagedEnvFilePath(); p != "" {
		if v, err := readEnvValueFromFile(p, "ARXONT_INGEST_URL"); err != nil {
			return "", err
		} else if v != "" {
			return v, nil
		}
		if v, err := readEnvValueFromFile(p, "ARXONT_API_URL"); err != nil {
			return "", err
		} else if v != "" {
			return normalizeBaseURLToIngest(v), nil
		}
	}
	if v, err := readEnvValueFromDotEnv("ARXONT_INGEST_URL"); err != nil {
		return "", err
	} else if v != "" {
		return v, nil
	}
	if v, err := readEnvValueFromDotEnv("ARXONT_API_URL"); err != nil {
		return "", err
	} else if v != "" {
		return normalizeBaseURLToIngest(v), nil
	}
	return "", errors.New("ARXONT_INGEST_URL / ARXONT_API_URL no configuradas")
}

// normalizeBaseURLToIngest acepta tanto `https://host` como rutas absolutas
// (`https://host/api/ingest`, `https://host/api/v1/agent/ingest`).
//
// Comportamiento (PR-1.4):
//   - Path explícito (legacy o consolidado) → respetado tal cual.
//   - Solo origen (sin path) → completa con el path CONSOLIDADO nuevo
//     (`/api/v1/agent/ingest`), que es el default recomendado para nuevas
//     instalaciones porque permite al SecOps del cliente whitelist con una
//     sola regla de firewall.
//
// Hosts existentes con `ARXONT_INGEST_URL=https://host/api/ingest` siguen
// funcionando: el backend mantiene esa ruta indefinidamente.
func normalizeBaseURLToIngest(raw string) string {
	return normalizeAPIBaseToIngest(raw)
}

// arxontManagedEnvFilePath devuelve la ruta del fichero KEY=value instalado por
// los scripts de bootstrap (Windows: Program Files\Arxont\.env; Linux: /etc/arxont/env).
func arxontManagedEnvFilePath() string {
	if p := strings.TrimSpace(os.Getenv("ARXONT_ENV_FILE")); p != "" {
		return p
	}
	switch runtime.GOOS {
	case "windows":
		pf := strings.TrimSpace(os.Getenv("ProgramW6432"))
		if pf == "" {
			pf = strings.TrimSpace(os.Getenv("ProgramFiles"))
		}
		if pf == "" {
			return ""
		}
		return filepath.Join(pf, "Arxont", ".env")
	case "linux", "darwin":
		return "/etc/arxont/env"
	default:
		return ""
	}
}

func readEnvValueFromFile(path, targetKey string) (string, error) {
	if strings.TrimSpace(path) == "" {
		return "", nil
	}
	file, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", nil
		}
		return "", err
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.SplitN(line, "=", 2)
		if len(parts) != 2 {
			continue
		}
		key := strings.TrimSpace(parts[0])
		value := strings.TrimSpace(parts[1])
		value = strings.Trim(value, "\"'")
		if key == targetKey && value != "" {
			return value, nil
		}
	}
	if err := scanner.Err(); err != nil {
		return "", err
	}
	return "", nil
}

func readEnvValueFromDotEnv(targetKey string) (string, error) {
	return readEnvValueFromFile(".env", targetKey)
}

// UpdateTokenInEnvFile actualiza ARXONT_TOKEN con escritura atómica (tmp + rename).
func UpdateTokenInEnvFile(envPath, newToken string) error {
	envPath = strings.TrimSpace(envPath)
	newToken = strings.TrimSpace(newToken)
	if envPath == "" {
		return errors.New("envPath vacío")
	}
	if newToken == "" {
		return errors.New("newToken vacío")
	}

	original := []byte{}
	if b, err := os.ReadFile(envPath); err == nil {
		original = b
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("leer env file: %w", err)
	}

	lines := strings.Split(strings.ReplaceAll(string(original), "\r\n", "\n"), "\n")
	out := make([]string, 0, len(lines)+1)
	replaced := false
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "ARXONT_TOKEN=") {
			out = append(out, "ARXONT_TOKEN="+newToken)
			replaced = true
			continue
		}
		out = append(out, line)
	}
	if !replaced {
		out = append(out, "ARXONT_TOKEN="+newToken)
	}
	content := strings.Join(out, "\n")
	if !strings.HasSuffix(content, "\n") {
		content += "\n"
	}

	dir := filepath.Dir(envPath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("crear directorio env: %w", err)
	}

	tmp, err := os.CreateTemp(dir, ".arxont-env-*")
	if err != nil {
		return fmt.Errorf("crear temporal env: %w", err)
	}
	tmpPath := tmp.Name()
	defer func() {
		_ = os.Remove(tmpPath)
	}()

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temporal env: %w", err)
	}
	if _, err := tmp.WriteString(content); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("escribir temporal env: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("fsync temporal env: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("cerrar temporal env: %w", err)
	}
	if err := os.Rename(tmpPath, envPath); err != nil {
		return fmt.Errorf("rename atómico env: %w", err)
	}

	// Forzar permisos correctos en el archivo final.
	// El rename puede heredar permisos del destino existente en algunos filesystems.
	if err := os.Chmod(envPath, 0o600); err != nil {
		slog.Warn("no se pudo ajustar permisos del env",
			"path", envPath,
			"err", err,
			"component", "buffer")
	}

	dirPath := filepath.Dir(envPath)
	if strings.Contains(dirPath, "arxont") || strings.Contains(dirPath, "Arxont") {
		if err := os.Chmod(dirPath, 0o700); err != nil {
			slog.Warn("no se pudo ajustar permisos del directorio del env",
				"path", dirPath,
				"err", err,
				"component", "buffer")
		}
	}
	return nil
}

func maskAPIKey(key string) string {
	if len(key) <= 6 {
		return "***"
	}
	return key[:3] + "..." + key[len(key)-3:]
}
