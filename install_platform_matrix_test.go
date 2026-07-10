package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// installMatrixTargets son los artefactos que publica build.sh y consume install-macos.sh / CDN.
var installMatrixTargets = []struct {
	goos   string
	goarch string
	suffix string
}{
	{"linux", "amd64", "arxont-agent-linux-amd64"},
	{"linux", "arm64", "arxont-agent-linux-arm64"},
	{"darwin", "amd64", "arxont-agent-darwin-amd64"},
	{"darwin", "arm64", "arxont-agent-darwin-arm64"},
	{"windows", "amd64", "arxont-agent-windows-amd64.exe"},
}

// forbiddenInstallStubStrings detectan stubs Linux-only en rutas críticas de --install.
var forbiddenInstallStubStrings = []string{
	"writeManagedEnvForServiceInstall solo está soportado en Linux",
}

// TestInstallPlatformMatrix_crossCompile verifica que todas las plataformas de release compilan.
func TestInstallPlatformMatrix_crossCompile(t *testing.T) {
	if testing.Short() {
		t.Skip("short mode: omitiendo cross-compile de 5 binarios")
	}
	dir := t.TempDir()
	for _, target := range installMatrixTargets {
		target := target
		t.Run(target.goos+"_"+target.goarch, func(t *testing.T) {
			t.Parallel()
			out := filepath.Join(dir, target.suffix)
			cmd := exec.Command("go", "build", "-trimpath", "-buildvcs=false", "-o", out, ".")
			cmd.Env = append(os.Environ(),
				"CGO_ENABLED=0",
				"GOOS="+target.goos,
				"GOARCH="+target.goarch,
			)
			if outBytes, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("go build %s/%s: %v\n%s", target.goos, target.goarch, err, outBytes)
			}
			data, err := os.ReadFile(out)
			if err != nil {
				t.Fatalf("read binary: %v", err)
			}
			content := string(data)
			for _, forbidden := range forbiddenInstallStubStrings {
				if strings.Contains(content, forbidden) {
					t.Fatalf("binario %s/%s contiene stub prohibido: %q", target.goos, target.goarch, forbidden)
				}
			}
		})
	}
}

// TestInstallPlatformMatrix_darwinHasManagedEnvPath asegura que arxontManagedEnvFilePath
// devuelve ruta en el SO del test runner (linux CI) para darwin vía código compartido.
func TestInstallPlatformMatrix_darwinHasManagedEnvPath(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("solo linux/darwin en CI")
	}
	t.Setenv("ARXONT_ENV_FILE", "")
	switch runtime.GOOS {
	case "linux", "darwin":
		if got := arxontManagedEnvFilePath(); got != "/etc/arxont/env" {
			t.Fatalf("arxontManagedEnvFilePath() = %q, want /etc/arxont/env", got)
		}
	}
}
