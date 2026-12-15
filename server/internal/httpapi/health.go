package httpapi

import (
	"net/http"

	v1 "github.com/gtese/argus/contracts/v1"
)

func NewHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok","service":"argus-server","schema_version":"` + v1.SchemaVersion + `"}`))
	})
	return mux
}
