// auth_systemd_credential.go — Carga de credenciales vía systemd
// `LoadCredential=` (Bloque F #13).
//
// Por qué importa
//
//	Sin esto, el token de ingesta del agente vive en `/etc/arxont/env`
//	o en variables de entorno del servicio. Ambos approaches tienen
//	debilidades operacionales:
//	  - `/etc/arxont/env`: persiste en disco; un backup mal-permisado o
//	    una copia del FS expone el token.
//	  - `Environment=ARXONT_TOKEN=...` en la unit: visible en
//	    `systemctl show arxont-agent` y termina en `journalctl` si el
//	    operador hace `set -x` o un dump de env.
//
//	`LoadCredential=` (systemd ≥ 247) carga el secret desde un origen
//	(archivo, TPM, encrypted blob) hacia un directorio tmpfs efímero,
//	montado SOLO para el proceso del servicio, sin tocar el FS principal.
//	El secret nunca aparece en logs ni en `systemctl show`.
//
// Cómo integrar en una unit systemd
//
//	[Service]
//	LoadCredential=arxont_token:/root/secrets/arxont_token
//	# o, con TPM-sealed:
//	LoadCredentialEncrypted=arxont_token:/etc/credstore.encrypted/arxont_token
//
//	Al arrancar, systemd setea $CREDENTIALS_DIRECTORY al tmpfs y el
//	archivo `arxont_token` queda en `$CREDENTIALS_DIRECTORY/arxont_token`.
//
// Cómo lo lee el agente
//
//	`readSystemdCredential("arxont_token")` lee ese archivo (o devuelve
//	"" si la env no está definida). Es la fuente PREFERIDA: si está,
//	gana a env vars y a env files.
//
// Compatibilidad
//
//	No requiere systemd: si `$CREDENTIALS_DIRECTORY` no está definida
//	(arranque manual, contenedor sin systemd, macOS launchd), la
//	función devuelve "" y el agente cae a las fuentes tradicionales.
//	100 % backward-compatible.
//
// Greenness
//
//	Solo una lectura de archivo al arranque + en cada refresh de
//	token (raro). Cero overhead en hot path.
package main

import (
	"os"
	"path/filepath"
	"strings"
)

// systemdCredentialName devuelve el nombre canónico del credential
// que el agente espera. Si el operador quiere usar otro nombre debe
// configurar `LoadCredential=token-arxont:/origen` y exportar
// `ARXONT_SYSTEMD_CREDENTIAL_NAME=token-arxont`.
func systemdCredentialName() string {
	if v := strings.TrimSpace(os.Getenv("ARXONT_SYSTEMD_CREDENTIAL_NAME")); v != "" {
		return v
	}
	return "arxont_token"
}

// readSystemdCredential lee el credential `name` desde
// `$CREDENTIALS_DIRECTORY/name`. Devuelve ("", nil) si:
//   - `$CREDENTIALS_DIRECTORY` no está definida (arranque sin systemd
//     o sin LoadCredential configurado).
//   - El archivo no existe (el operador olvidó configurar LoadCredential
//     para este nombre).
//
// Devuelve (valor, nil) si el credential se leyó correctamente.
// Devuelve ("", err) solo en errores inesperados de E/S (FS corrupto).
//
// El valor se devuelve con `TrimSpace` aplicado (importante: muchos
// flujos de aprovisionamiento añaden `\n` al final del secret).
func readSystemdCredential(name string) (string, error) {
	credDir := strings.TrimSpace(os.Getenv("CREDENTIALS_DIRECTORY"))
	if credDir == "" {
		return "", nil
	}
	if strings.TrimSpace(name) == "" {
		return "", nil
	}
	path := filepath.Join(credDir, name)
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return "", nil // credential no aprovisionado por systemd; no es error.
		}
		return "", err
	}
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" {
		logWarn("config", "credential systemd existe pero está vacío; usando fuentes alternativas de token", map[string]any{
			"credential": name,
			"path":       path,
		})
		return "", nil
	}
	return trimmed, nil
}

// resolveTokenFromSystemdCredential es el wrapper de alto nivel que
// `resolveAPIToken` usa para intentar la fuente systemd ANTES de
// cualquier otra. Devuelve ("", nil) si no está disponible (caller
// sigue con env files / env vars).
func resolveTokenFromSystemdCredential() (string, error) {
	return readSystemdCredential(systemdCredentialName())
}
