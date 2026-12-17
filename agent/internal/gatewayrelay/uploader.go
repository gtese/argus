package gatewayrelay

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	v1 "github.com/gtese/argus/contracts/v1"
)

const maxGatewayUploadResponse = 64 << 10

type Uploader struct {
	ServerURL string
	Client    *http.Client
}

func (u Uploader) Heartbeat(ctx context.Context) error {
	if u.Client == nil {
		return errors.New("gateway uploader HTTP client is required")
	}
	parsed, err := url.Parse(u.ServerURL)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" {
		return errors.New("gateway uploader server URL must be an absolute https URL")
	}
	endpoint := strings.TrimRight(u.ServerURL, "/") + "/gateway/v1/heartbeat"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, nil)
	if err != nil {
		return fmt.Errorf("create gateway heartbeat request: %w", err)
	}
	resp, err := u.Client.Do(req)
	if err != nil {
		return fmt.Errorf("send gateway heartbeat: %w", err)
	}
	defer resp.Body.Close()
	responseBody, err := io.ReadAll(io.LimitReader(resp.Body, maxGatewayUploadResponse+1))
	if err != nil {
		return fmt.Errorf("read gateway heartbeat response: %w", err)
	}
	if len(responseBody) > maxGatewayUploadResponse {
		return errors.New("gateway heartbeat response is too large")
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("gateway heartbeat rejected with HTTP %d", resp.StatusCode)
	}
	return nil
}

func (u Uploader) Send(ctx context.Context, batch v1.GatewayBatch) error {
	if u.Client == nil {
		return errors.New("gateway uploader HTTP client is required")
	}
	parsed, err := url.Parse(u.ServerURL)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" {
		return errors.New("gateway uploader server URL must be an absolute https URL")
	}
	if err := batch.Validate(); err != nil {
		return fmt.Errorf("invalid gateway batch: %w", err)
	}
	body, err := json.Marshal(batch)
	if err != nil {
		return fmt.Errorf("encode gateway batch: %w", err)
	}
	endpoint := strings.TrimRight(u.ServerURL, "/") + "/gateway/v1/summaries"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("create gateway upload request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := u.Client.Do(req)
	if err != nil {
		return fmt.Errorf("upload gateway batch: %w", err)
	}
	defer resp.Body.Close()
	responseBody, err := io.ReadAll(io.LimitReader(resp.Body, maxGatewayUploadResponse+1))
	if err != nil {
		return fmt.Errorf("read gateway upload response: %w", err)
	}
	if len(responseBody) > maxGatewayUploadResponse {
		return errors.New("gateway upload response is too large")
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("gateway upload rejected with HTTP %d", resp.StatusCode)
	}
	return nil
}
