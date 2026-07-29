// Package web 提供内嵌的前端页面。整站是单个 HTML 文件，编译进二进制，
// 部署时不需要额外的静态资源目录。
package web

import _ "embed"

//go:embed index.html
var IndexHTML []byte
