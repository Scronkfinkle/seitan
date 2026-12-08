// Package web holds the static browser client.
package web

import "embed"

//go:embed index.html app.js room.js markdown.js render.js style.css consent.html consent.js invite.html invite.js replay.html replay.js
var FS embed.FS
