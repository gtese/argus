package gatewayrelay

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestUploaderHeartbeatUsesGatewayEndpoint(t *testing.T) {
	var method, path string
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		method, path = r.Method, r.URL.Path
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	uploader := Uploader{ServerURL: server.URL, Client: server.Client()}
	if err := uploader.Heartbeat(t.Context()); err != nil {
		t.Fatal(err)
	}
	if method != http.MethodPost || path != "/gateway/v1/heartbeat" {
		t.Fatalf("heartbeat request = %s %s", method, path)
	}
}
