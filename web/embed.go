// Package web holds the interface, built by `task web:build` into dist/.
package web

import "embed"

// Dist is the built interface. It holds only .gitkeep until the interface is built.
//
//go:embed all:dist
var Dist embed.FS
