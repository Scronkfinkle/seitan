// Package web holds the static browser client.
package web

import "embed"

//go:embed index.html app.js room.js style.css
var FS embed.FS
