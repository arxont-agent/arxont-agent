//go:build darwin

// service_patch_darwin_test.go — Tests del patch launchd plist.
//
// Verifica que `transformLaunchdPlistLines` + `insertMissingLaunchdPlistKeys`
// son idempotentes, no duplican claves existentes, y producen un plist
// válido (XML bien formado, claves canónicas presentes).
package main

import (
	"strings"
	"testing"
)

// kardianosSampleMinimalPlist es el plist que `kardianos/service` v1.2
// genera en darwin para arxont-agent. Lo usamos como base para
// verificar que el patch añade lo que falta sin tocar lo que ya está.
const kardianosSampleMinimalPlist = `<?xml version='1.0' encoding='UTF-8'?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd" >
<plist version='1.0'>
  <dict>
    <key>Label</key>
    <string>arxont-agent</string>
    <key>ProgramArguments</key>
    <array>
      <string>/usr/local/bin/arxont-agent</string>
    </array>
    <key>SessionCreate</key>
    <true/>
    <key>UserName</key>
    <string>root</string>
  </dict>
</plist>
`

func TestTransformLaunchdPlist_DetectsMissingKeys(t *testing.T) {
	lines := strings.Split(kardianosSampleMinimalPlist, "\n")
	_, meta := transformLaunchdPlistLines(lines)
	if meta.hasKeepAlive {
		t.Error("KeepAlive no debería estar presente en el plist kardianos minimal")
	}
	if meta.hasThrottleInterval {
		t.Error("ThrottleInterval no debería estar presente")
	}
	if meta.hasExitTimeOut {
		t.Error("ExitTimeOut no debería estar presente")
	}
	if meta.hasRunAtLoad {
		t.Error("RunAtLoad no debería estar presente")
	}
	if meta.hasStandardOutPath || meta.hasStandardErrorPath {
		t.Error("StandardOutPath/StandardErrorPath no deberían estar presentes")
	}
	if meta.dictOpenLine < 0 {
		t.Error("dictOpenLine debería localizar el primer <dict>")
	}
}

func TestInsertMissingLaunchdPlistKeys_AddsAllSixKeys(t *testing.T) {
	lines := strings.Split(kardianosSampleMinimalPlist, "\n")
	out, meta := transformLaunchdPlistLines(lines)
	out = insertMissingLaunchdPlistKeys(out, meta)
	joined := strings.Join(out, "\n")

	required := []string{
		"<key>KeepAlive</key>",
		"<key>ThrottleInterval</key>",
		"<integer>5</integer>",
		"<key>ExitTimeOut</key>",
		"<integer>45</integer>",
		"<key>RunAtLoad</key>",
		"<true/>",
		"<key>StandardOutPath</key>",
		"<string>/var/log/arxont-agent.out.log</string>",
		"<key>StandardErrorPath</key>",
		"<string>/var/log/arxont-agent.err.log</string>",
	}
	for _, r := range required {
		if !strings.Contains(joined, r) {
			t.Errorf("plist parcheado no contiene %q", r)
		}
	}
}

func TestInsertMissingLaunchdPlistKeys_PreservesExistingKeys(t *testing.T) {
	lines := strings.Split(kardianosSampleMinimalPlist, "\n")
	out, meta := transformLaunchdPlistLines(lines)
	out = insertMissingLaunchdPlistKeys(out, meta)
	joined := strings.Join(out, "\n")

	// Las claves preexistentes deben seguir intactas.
	preexisting := []string{
		"<key>Label</key>",
		"<string>arxont-agent</string>",
		"<key>ProgramArguments</key>",
		"<string>/usr/local/bin/arxont-agent</string>",
		"<key>SessionCreate</key>",
		"<key>UserName</key>",
		"<string>root</string>",
	}
	for _, p := range preexisting {
		if !strings.Contains(joined, p) {
			t.Errorf("clave preexistente perdida tras patch: %q", p)
		}
	}
}

func TestPatchIsIdempotent(t *testing.T) {
	// Aplicar el patch dos veces debe producir EXACTAMENTE el mismo
	// resultado que aplicarlo una sola vez (idempotencia: no duplicar
	// claves al reinstalar).
	lines := strings.Split(kardianosSampleMinimalPlist, "\n")
	out1, m1 := transformLaunchdPlistLines(lines)
	out1 = insertMissingLaunchdPlistKeys(out1, m1)

	out2, m2 := transformLaunchdPlistLines(out1)
	out2 = insertMissingLaunchdPlistKeys(out2, m2)

	if strings.Join(out1, "\n") != strings.Join(out2, "\n") {
		t.Fatal("el patch NO es idempotente: la segunda aplicación cambió el resultado (potencial duplicación de claves)")
	}

	// Sanity: no debe haber dos `<key>KeepAlive</key>` (duplicación).
	if strings.Count(strings.Join(out2, "\n"), "<key>KeepAlive</key>") != 1 {
		t.Fatal("KeepAlive aparece más de una vez tras dos patches (duplicación)")
	}
}

func TestPatchOnEmptyPlistReturnsUnchanged(t *testing.T) {
	// Plist vacío o sin `<dict>` debe ser tratado defensivamente: no
	// pánico, no escribir nada falso.
	lines := []string{`<?xml version='1.0' encoding='UTF-8'?>`, `<plist version='1.0'></plist>`}
	out, meta := transformLaunchdPlistLines(lines)
	out = insertMissingLaunchdPlistKeys(out, meta)
	if len(out) != 2 {
		t.Fatalf("plist sin <dict> NO debería ser modificado (out=%d líneas, want 2)", len(out))
	}
	if meta.dictOpenLine != -1 {
		t.Fatal("dictOpenLine debería ser -1 cuando no hay <dict>")
	}
}

func TestPatchPreservesKeysWithUnusualWhitespace(t *testing.T) {
	// El plist real puede venir con indentación distinta. El detector
	// de keys debe ignorar el whitespace alrededor.
	plistWithTabs := "<plist version='1.0'>\n<dict>\n\t<key>KeepAlive</key>\n\t<true/>\n</dict>\n</plist>"
	lines := strings.Split(plistWithTabs, "\n")
	_, meta := transformLaunchdPlistLines(lines)
	if !meta.hasKeepAlive {
		t.Fatal("hasKeepAlive falló cuando la key venía con tabs en lugar de spaces")
	}
}
