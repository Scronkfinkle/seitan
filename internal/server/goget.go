package server

import (
	"html"
	"net/http"
	"strings"
)

// GoImport makes the relay answer `go get` vanity-import lookups, so that
// `go install seitan.chat/cmd/seitan@latest` resolves to the source repo.
// Leave Module empty (the default) to disable; self-hosted relays on other
// domains should not claim the seitan.chat module path.
type GoImport struct {
	Module string // e.g. "seitan.chat"
	Repo   string // e.g. "https://github.com/Scronkfinkle/seitan"
}

// goGet intercepts requests carrying ?go-get=1 (as sent by the go tool) for
// any path under the module and serves the go-import meta tag.
func goGet(gi GoImport, next http.Handler) http.Handler {
	if gi.Module == "" || gi.Repo == "" {
		return next
	}
	page := "<!doctype html><html><head>" +
		`<meta name="go-import" content="` + html.EscapeString(gi.Module+" git "+gi.Repo) + `">` +
		`<meta name="go-source" content="` + html.EscapeString(gi.Module+" "+gi.Repo+" "+
		strings.TrimSuffix(gi.Repo, "/")+"/tree/main{/dir} "+strings.TrimSuffix(gi.Repo, "/")+"/blob/main{/dir}/{file}#L{line}") + `">` +
		"</head><body>go get " + html.EscapeString(gi.Module) + "</body></html>"
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Query().Get("go-get") == "1" {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Write([]byte(page))
			return
		}
		next.ServeHTTP(w, r)
	})
}
