package main

import (
	"log"
	"net/http"
	"os"
	"time"

	"github.com/gtese/argus/server/internal/config"
	"github.com/gtese/argus/server/internal/httpapi"
)

func main() {
	cfg, err := config.Load(os.Getenv)
	if err != nil {
		log.Fatal(err)
	}
	server := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           httpapi.NewHandler(),
		ReadHeaderTimeout: 5 * time.Second,
	}
	log.Printf("argus-server listening on %s", cfg.ListenAddr)
	log.Fatal(server.ListenAndServe())
}
