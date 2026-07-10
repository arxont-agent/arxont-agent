package energy

import (
	"io/fs"
	"os"
	"testing"
	"time"
)

type mockDirEntry struct {
	name  string
	isDir bool
}

func (m mockDirEntry) Name() string               { return m.name }
func (m mockDirEntry) IsDir() bool                { return m.isDir }
func (m mockDirEntry) Type() fs.FileMode          { return 0 }
func (m mockDirEntry) Info() (fs.FileInfo, error) { return nil, nil }

func TestDiscoverRAPLPathsWithDRAMSubdomain(t *testing.T) {
	originalReadDir := readDir
	originalReadFile := readFile
	originalStatFile := statFile
	t.Cleanup(func() {
		readDir = originalReadDir
		readFile = originalReadFile
		statFile = originalStatFile
	})

	readDir = func(string) ([]os.DirEntry, error) {
		return []os.DirEntry{
			mockDirEntry{name: "intel-rapl:0:0", isDir: true},
			mockDirEntry{name: "intel-rapl:0:1", isDir: true},
		}, nil
	}
	statFile = func(path string) (os.FileInfo, error) {
		switch path {
		case intelRAPLBasePath + "/energy_uj",
			intelRAPLBasePath + "/intel-rapl:0:0/energy_uj",
			intelRAPLBasePath + "/intel-rapl:0:1/energy_uj":
			return nil, nil
		default:
			return nil, os.ErrNotExist
		}
	}
	readFile = func(path string) ([]byte, error) {
		switch path {
		case intelRAPLBasePath + "/intel-rapl:0:0/name":
			return []byte("package-0\n"), nil
		case intelRAPLBasePath + "/intel-rapl:0:1/name":
			return []byte("dram\n"), nil
		default:
			return nil, os.ErrNotExist
		}
	}

	paths, err := discoverRAPLPaths()
	if err != nil {
		t.Fatalf("discoverRAPLPaths: %v", err)
	}
	wantPkg := intelRAPLBasePath + "/intel-rapl:0:0/energy_uj"
	wantDRAM := intelRAPLBasePath + "/intel-rapl:0:1/energy_uj"
	if paths.packagePath != wantPkg {
		t.Fatalf("packagePath=%q want %q", paths.packagePath, wantPkg)
	}
	if paths.dramPath != wantDRAM {
		t.Fatalf("dramPath=%q want %q", paths.dramPath, wantDRAM)
	}
}

func TestDiscoverRAPLPathsWithoutDRAMUsesRootPackage(t *testing.T) {
	originalReadDir := readDir
	originalReadFile := readFile
	originalStatFile := statFile
	t.Cleanup(func() {
		readDir = originalReadDir
		readFile = originalReadFile
		statFile = originalStatFile
	})

	readDir = func(string) ([]os.DirEntry, error) {
		return nil, os.ErrNotExist
	}
	statFile = func(path string) (os.FileInfo, error) {
		if path == intelRAPLBasePath+"/energy_uj" {
			return nil, nil
		}
		return nil, os.ErrNotExist
	}
	readFile = func(string) ([]byte, error) {
		return nil, os.ErrNotExist
	}

	paths, err := discoverRAPLPaths()
	if err != nil {
		t.Fatalf("discoverRAPLPaths: %v", err)
	}
	if paths.packagePath != intelRAPLBasePath+"/energy_uj" {
		t.Fatalf("packagePath=%q", paths.packagePath)
	}
	if paths.dramPath != "" {
		t.Fatalf("dramPath=%q want empty", paths.dramPath)
	}
}

func TestNewReaderTelemetryWithoutDRAMStillRAPL(t *testing.T) {
	originalReadDir := readDir
	originalReadFile := readFile
	originalStatFile := statFile
	t.Cleanup(func() {
		readDir = originalReadDir
		readFile = originalReadFile
		statFile = originalStatFile
	})

	readDir = func(string) ([]os.DirEntry, error) {
		return nil, nil
	}
	statFile = func(path string) (os.FileInfo, error) {
		if path == intelRAPLBasePath+"/energy_uj" {
			return nil, nil
		}
		return nil, os.ErrNotExist
	}
	readFile = func(path string) ([]byte, error) {
		if path == intelRAPLBasePath+"/energy_uj" {
			return []byte("1000\n"), nil
		}
		return nil, os.ErrNotExist
	}

	reader, err := NewReader("telemetria")
	if err != nil {
		t.Fatalf("NewReader: %v", err)
	}
	if reader.Source() != SourceRAPL {
		t.Fatalf("source=%s", reader.Source())
	}
	if !reader.HasRAPLDomain(RAPLDomainPackage) {
		t.Fatal("expected package domain")
	}
	if reader.HasRAPLDomain(RAPLDomainDRAM) {
		t.Fatal("unexpected dram domain")
	}
}

func TestReadEnergyReadingForDomainDRAM(t *testing.T) {
	originalReadFile := readFile
	originalNow := now
	t.Cleanup(func() {
		readFile = originalReadFile
		now = originalNow
	})

	base := time.Unix(1_700_000_100, 0)
	step := 0
	now = func() time.Time {
		step++
		return base.Add(time.Duration(step) * time.Millisecond)
	}
	readFile = func(path string) ([]byte, error) {
		switch path {
		case "/mock/pkg":
			return []byte("1000000\n"), nil
		case "/mock/dram":
			return []byte("2000000\n"), nil
		default:
			return nil, os.ErrNotExist
		}
	}

	reader := NewRAPLReaderForPaths("/mock/pkg", "/mock/dram")
	if !reader.HasRAPLDomain(RAPLDomainDRAM) {
		t.Fatal("expected dram")
	}
	r, err := reader.ReadEnergyReadingForDomain(RAPLDomainDRAM)
	if err != nil {
		t.Fatalf("read dram: %v", err)
	}
	if r.EnergyMicroJoules != 2_000_000 {
		t.Fatalf("got %d", r.EnergyMicroJoules)
	}
}

func TestDiscoverRAPLPathsAMDPackage(t *testing.T) {
	originalReadDir := readDir
	originalReadFile := readFile
	originalStatFile := statFile
	t.Cleanup(func() {
		readDir = originalReadDir
		readFile = originalReadFile
		statFile = originalStatFile
	})

	readDir = func(path string) ([]os.DirEntry, error) {
		if path == intelRAPLBasePath {
			return nil, os.ErrNotExist
		}
		if path == amdRAPLBasePath {
			return nil, os.ErrNotExist
		}
		return nil, os.ErrNotExist
	}
	statFile = func(path string) (os.FileInfo, error) {
		if path == amdRAPLBasePath+"/energy_uj" {
			return nil, nil
		}
		return nil, os.ErrNotExist
	}
	readFile = func(string) ([]byte, error) {
		return nil, os.ErrNotExist
	}

	paths, err := discoverRAPLPaths()
	if err != nil {
		t.Fatalf("discoverRAPLPaths: %v", err)
	}
	want := amdRAPLBasePath + "/energy_uj"
	if paths.packagePath != want {
		t.Fatalf("packagePath=%q want %q", paths.packagePath, want)
	}
}

func TestNewReaderTelemetryPrefersIntelOverAMD(t *testing.T) {
	originalReadDir := readDir
	originalStatFile := statFile
	t.Cleanup(func() {
		readDir = originalReadDir
		statFile = originalStatFile
	})

	statFile = func(path string) (os.FileInfo, error) {
		switch path {
		case intelRAPLBasePath + "/energy_uj", amdRAPLBasePath + "/energy_uj":
			return nil, nil
		default:
			return nil, os.ErrNotExist
		}
	}
	readDir = func(path string) ([]os.DirEntry, error) {
		if path == intelRAPLBasePath || path == amdRAPLBasePath {
			return nil, nil
		}
		return nil, os.ErrNotExist
	}

	reader, err := NewReader("telemetria")
	if err != nil {
		t.Fatalf("NewReader: %v", err)
	}
	if reader.Source() != SourceRAPL {
		t.Fatalf("source=%s", reader.Source())
	}
}
