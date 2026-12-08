package client

import (
	"path/filepath"
	"runtime"
	"testing"
)

func TestStatePath(t *testing.T) {
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" || runtime.GOOS == "ios" {
		t.Skip("XDG resolution is unix-only")
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	xdg := t.TempDir()
	fallback := filepath.Join(home, ".local", "state", "seitan", "rooms.json")
	for _, tc := range []struct{ name, override, xdg, want string }{
		{"xdg set", "", xdg, filepath.Join(xdg, "seitan", "rooms.json")},
		{"xdg unset", "", "", fallback},
		{"xdg relative ignored", "", "rel/state", fallback},
		{"override", "/tmp/x.json", xdg, "/tmp/x.json"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("SEITAN_STATE", tc.override)
			t.Setenv("XDG_STATE_HOME", tc.xdg)
			got, err := StatePath()
			if err != nil {
				t.Fatal(err)
			}
			if got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}
