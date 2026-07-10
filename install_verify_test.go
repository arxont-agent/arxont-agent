package main

import "testing"

func TestInstallVerifyHintFromResult(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name   string
		result collectionCycleResult
		reg    bool
		want   string
	}{
		{
			name:   "limit",
			result: collectionCycleResult{HostLimitReached: true},
			want:   "límite de hosts del plan alcanzado en ARXONT.",
		},
		{
			name:   "paused",
			result: collectionCycleResult{HostPaused: true},
			want:   "el host está pausado en ARXONT; no se aceptan métricas.",
		},
		{
			name:   "decommissioned",
			result: collectionCycleResult{Decommissioned: true},
			want:   "el host está archivado en ARXONT (standby remoto).",
		},
		{
			name:   "register_only",
			result: collectionCycleResult{RegisterOK: true},
			want:   "el host se registró en ARXONT pero la primera ingesta aún no fue aceptada.",
		},
		{
			name: "waiting",
			reg:  true,
			want: "esperando primera ingesta aceptada por ARXONT.",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := installVerifyHintFromResult(tc.result, tc.reg)
			if got != tc.want {
				t.Fatalf("hint: got %q want %q", got, tc.want)
			}
		})
	}
}

func TestInstallVerifyCLITimeoutBounds(t *testing.T) {
	t.Parallel()
	if installVerifyMinTimeout >= installVerifyMaxTimeout {
		t.Fatal("min must be < max")
	}
}
