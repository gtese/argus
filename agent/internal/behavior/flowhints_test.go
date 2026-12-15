package behavior

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"
)

func TestParseDomainProtocolExtractsHTTPAndProxyTargets(t *testing.T) {
	if got, source := parseDomainProtocol(80, []byte("GET / HTTP/1.1\r\nHost: Docs.Example.COM:8080\r\n\r\n")); got != "docs.example.com" || source != "http_host" {
		t.Fatalf("HTTP host = %q (%s)", got, source)
	}
	if got, source := parseDomainProtocol(3128, []byte("CONNECT chat.openai.com:443 HTTP/1.1\r\n")); got != "chat.openai.com" || source != "proxy_connect" {
		t.Fatalf("proxy target = %q (%s)", got, source)
	}
}

func TestParseTLSSNIExtractsServerNameWithoutDecryption(t *testing.T) {
	domain := "api.example.com"
	serverName := make([]byte, 0, len(domain)+5)
	serverName = append(serverName, 0)
	serverName = binary.BigEndian.AppendUint16(serverName, uint16(len(domain)))
	serverName = append(serverName, domain...)
	nameList := make([]byte, 2+len(serverName))
	binary.BigEndian.PutUint16(nameList[0:2], uint16(len(serverName)))
	copy(nameList[2:], serverName)
	sniExt := make([]byte, 4+len(nameList))
	binary.BigEndian.PutUint16(sniExt[0:2], 0)
	binary.BigEndian.PutUint16(sniExt[2:4], uint16(len(nameList)))
	copy(sniExt[4:], nameList)

	body := []byte{1, 0, 0, 0, 3, 3}
	body = append(body, make([]byte, 32)...)
	body = append(body, 0)             // session id length
	body = append(body, 0, 2, 0x13, 1) // cipher suites
	body = append(body, 1, 0)          // compression methods
	body = binary.BigEndian.AppendUint16(body, uint16(len(sniExt)))
	body = append(body, sniExt...)
	binary.BigEndian.PutUint16(body[1:3], uint16(len(body)-4))
	record := []byte{0x16, 0x03, 0x01}
	record = binary.BigEndian.AppendUint16(record, uint16(len(body)))
	record = append(record, body...)
	if got := parseTLSSNI(record); got != domain {
		t.Fatalf("parseTLSSNI() = %q, want %q", got, domain)
	}
}

func TestFlowHintCacheUsesDNSAnswersWithoutStoringPayload(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	cache := newFlowHintCache(8, time.Minute)
	dns := make([]byte, 12)
	binary.BigEndian.PutUint16(dns[0:2], 0x1234)
	binary.BigEndian.PutUint16(dns[2:4], 0x8180)
	binary.BigEndian.PutUint16(dns[4:6], 1)
	binary.BigEndian.PutUint16(dns[6:8], 1)
	for _, label := range []string{"internal", "example", "com"} {
		dns = append(dns, byte(len(label)))
		dns = append(dns, label...)
	}
	dns = append(dns, 0, 0, 1, 0, 1)
	dns = append(dns, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 203, 0, 113, 9)
	cache.observeDNSAnswers(dns, now)
	socket := socketInfo{local: netip.MustParseAddr("172.16.50.110"), remote: netip.MustParseAddr("203.0.113.9"), protocol: "tcp", rport: 443}
	hint, ok := cache.lookup(socket, now.Add(time.Second))
	if !ok || hint.Domain != "internal.example.com" || hint.Source != "dns_response" {
		t.Fatalf("lookup = %+v %v", hint, ok)
	}
}
