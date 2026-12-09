// Package web содержит встроенные статические ресурсы интерфейса.
package web

import (
	"embed"
	"io/fs"
)

//go:embed static
var static embed.FS

// Files возвращает файловую систему статических ресурсов.
func Files() fs.FS {
	sub, err := fs.Sub(static, "static")
	if err != nil {
		panic(err)
	}
	return sub
}

// Index возвращает содержимое главной страницы.
func Index() ([]byte, error) {
	return static.ReadFile("static/index.html")
}
