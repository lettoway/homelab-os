//go:build unix

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"
)

// onlineClient 通过本机 Unix Domain Socket 与运行中的 homelabd 通信。
type onlineClient struct {
	socketPath string
	httpClient *http.Client
}

func newOnlineClient(socketPath string) (*onlineClient, error) {
	if socketPath == "" {
		return nil, fmt.Errorf("未配置 --unix-socket 路径")
	}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", socketPath)
		},
	}
	return &onlineClient{
		socketPath: socketPath,
		httpClient: &http.Client{
			Transport: transport,
			Timeout:   3 * time.Second,
		},
	}, nil
}

func (c *onlineClient) FetchHealthz(ctx context.Context) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://homelabd/healthz", nil)
	if err != nil {
		return "", err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", err
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("homelabd /healthz 返回状态码 %d: %s", resp.StatusCode, string(body))
	}
	return string(body), nil
}

func (c *onlineClient) RollbackActiveTx(ctx context.Context, txID string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://homelabd/api/v1/tx/"+txID+"/rollback", nil)
	if err != nil {
		return err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		var errBody map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&errBody)
		return fmt.Errorf("在线回滚失败 (HTTP %d): %v", resp.StatusCode, errBody)
	}
	return nil
}
