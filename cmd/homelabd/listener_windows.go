//go:build windows

package main

import (
	"errors"
	"net"
)

// listenUnixSocket 在 Windows 平台上明确拒绝 --unix-socket 参数，提示改用 --listen HTTP 通道。
func listenUnixSocket(_ string) (net.Listener, func(), error) {
	return nil, nil, errors.New("当前 Windows 平台不支持 --unix-socket，请改用 --listen HTTP 模式")
}
