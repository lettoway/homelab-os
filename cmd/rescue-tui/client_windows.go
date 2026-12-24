//go:build windows

package main

import (
	"context"
	"errors"
)

var errUnixSocketUnsupportedOnWindows = errors.New("Windows 平台不支持 Unix Socket 在线通道，自动切换至离线救援模式")

type onlineClient struct{}

func newOnlineClient(_ string) (*onlineClient, error) {
	return nil, errUnixSocketUnsupportedOnWindows
}

func (c *onlineClient) FetchHealthz(_ context.Context) (string, error) {
	return "", errUnixSocketUnsupportedOnWindows
}

func (c *onlineClient) RollbackActiveTx(_ context.Context, _ string) error {
	return errUnixSocketUnsupportedOnWindows
}
