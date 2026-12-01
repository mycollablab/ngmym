// Package web exposes the built frontend (web/dist, produced by "npm run
// build"). A binary built without it serves a short placeholder page.
package web

import (
	"embed"
	"io/fs"
)

//go:embed all:dist
var dist embed.FS

//go:embed placeholder
var placeholder embed.FS

// FS returns the frontend files with index.html at the root.
func FS() fs.FS {
	sub, err := fs.Sub(dist, "dist")
	if err != nil {
		panic(err)
	}
	if _, err := fs.Stat(sub, "index.html"); err != nil {
		if sub, err = fs.Sub(placeholder, "placeholder"); err != nil {
			panic(err)
		}
	}
	return sub
}

// Built reports whether the real interface is embedded.
func Built() bool {
	_, err := fs.Stat(dist, "dist/index.html")
	return err == nil
}
