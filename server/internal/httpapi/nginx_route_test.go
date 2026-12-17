package httpapi

import (
	"os"
	"strings"
	"testing"
)

func TestNginxMTLSRoutesIncludeEventsFingerprintAndSignedReleases(t *testing.T) {
	raw, err := os.ReadFile("../../../deploy/nginx/argus.conf")
	if err != nil {
		t.Fatal(err)
	}
	config := string(raw)
	marker := "# Argus device mTLS event ingress"
	index := strings.Index(config, marker)
	if index < 0 {
		t.Fatal("mTLS Nginx server block is missing")
	}
	mtls := config[index:]
	for _, route := range []string{
		"location = /agent/v1/events",
		"location = /gateway/v1/summaries",
		"location = /gateway/v1/heartbeat",
		"location = /agent/v1/renew",
		"location = /agent/v1/fingerprints/current",
		"location ^~ /agent/v1/releases/",
	} {
		start := strings.Index(mtls, route)
		if start < 0 {
			t.Fatalf("missing mTLS route %s", route)
		}
		block := mtls[start:]
		if next := strings.Index(block[1:], "location "); next >= 0 {
			block = block[:next+1]
		}
		for _, required := range []string{
			"ssl_verify_client on;",
			"proxy_set_header X-Argus-Client-Verify $ssl_client_verify;",
			"proxy_set_header X-Argus-Client-CN $argus_client_cn;",
			"proxy_set_header X-Argus-Client-Cert $ssl_client_escaped_cert;",
		} {
			if required == "ssl_verify_client on;" {
				if !strings.Contains(mtls[:strings.Index(mtls, "location ")], required) {
					t.Fatalf("mTLS server block does not require client certificates")
				}
				continue
			}
			if !strings.Contains(block, required) {
				t.Fatalf("route %s missing header %q", route, required)
			}
		}
	}
}
