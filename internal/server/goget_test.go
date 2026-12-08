package server_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"seitan.chat/internal/server"
)

func TestGoGetVanityImport(t *testing.T) {
	get := func(h http.Handler, path string) (int, string) {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("GET", path, nil))
		b, _ := io.ReadAll(rec.Body)
		return rec.Code, string(b)
	}

	mk := func(o server.Options) http.Handler {
		s, err := server.New(o)
		if err != nil {
			t.Fatal(err)
		}
		return s.Handler()
	}
	on := mk(server.Options{Limits: server.DefaultLimits, GoImport: server.GoImport{
		Module: "seitan.chat", Repo: "https://github.com/Scronkfinkle/seitan",
	}})
	for _, p := range []string{"/?go-get=1", "/cmd/seitan?go-get=1"} {
		code, body := get(on, p)
		if code != 200 || !strings.Contains(body, `<meta name="go-import" content="seitan.chat git https://github.com/Scronkfinkle/seitan">`) {
			t.Errorf("%s: %d %s", p, code, body)
		}
	}
	if code, _ := get(on, "/"); code != http.StatusFound {
		t.Errorf("plain / no longer redirects: %d", code)
	}

	off := mk(server.Options{Limits: server.DefaultLimits})
	if _, body := get(off, "/cmd/seitan?go-get=1"); strings.Contains(body, "go-import") {
		t.Error("vanity import served while disabled")
	}
}
