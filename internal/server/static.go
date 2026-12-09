package server

import (
	"io/fs"

	"netmgr/web"
)

// StaticFiles возвращает встроенную статику.
func StaticFiles() fs.FS {
	return web.Files()
}

// StaticIndex возвращает HTML главной страницы.
func StaticIndex() ([]byte, error) {
	return web.Index()
}
