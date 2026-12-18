package behavior

import (
	"encoding/binary"
	"net/netip"
	"strings"
	"sync"
	"time"
)

const DefaultMaxFlowHints = 4096

type domainHint struct {
	Domain  string
	Source  string
	Expires time.Time
}

type flowHintKey struct {
	sourceIP   string
	sourcePort uint16
	targetIP   string
	targetPort uint16
	protocol   string
}

type flowHintCache struct {
	mu      sync.RWMutex
	max     int
	ttl     time.Duration
	byFlow  map[flowHintKey]domainHint
	byIP    map[string]domainHint
	order   []flowHintKey
	ipOrder []string
	onHint  func(flowHintKey, domainHint)
}

func newFlowHintCache(max int, ttl time.Duration) *flowHintCache {
	if max <= 0 {
		max = DefaultMaxFlowHints
	}
	if ttl <= 0 {
		ttl = 10 * time.Minute
	}
	return &flowHintCache{
		max: max, ttl: ttl,
		byFlow: make(map[flowHintKey]domainHint),
		byIP:   make(map[string]domainHint),
	}
}

func (c *flowHintCache) lookup(socket socketInfo, now time.Time) (domainHint, bool) {
	if c == nil {
		return domainHint{}, false
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	key := flowHintKey{
		sourceIP: socket.local.String(), sourcePort: socket.lport,
		targetIP: socket.remote.String(), targetPort: socket.rport,
		protocol: socket.protocol,
	}
	if hint, ok := c.byFlow[key]; ok && hint.Expires.After(now) {
		return hint, true
	}
	if hint, ok := c.byIP[socket.remote.String()]; ok && hint.Expires.After(now) {
		return hint, true
	}
	return domainHint{}, false
}

func (c *flowHintCache) observePacket(packet []byte, now time.Time) {
	if len(packet) < 14 {
		return
	}
	offset := 14
	etherType := binary.BigEndian.Uint16(packet[12:14])
	if etherType == 0x8100 {
		if len(packet) < 18 {
			return
		}
		etherType = binary.BigEndian.Uint16(packet[16:18])
		offset = 18
	}
	if etherType != 0x0800 || len(packet) < offset+20 {
		return
	}
	ip := packet[offset:]
	ihl := int(ip[0]&0x0f) * 4
	if ip[0]>>4 != 4 || ihl < 20 || len(ip) < ihl {
		return
	}
	src := netip.AddrFrom4([4]byte{ip[12], ip[13], ip[14], ip[15]}).String()
	dst := netip.AddrFrom4([4]byte{ip[16], ip[17], ip[18], ip[19]}).String()
	payload := ip[ihl:]
	switch ip[9] {
	case 17:
		if len(payload) < 8 {
			return
		}
		sport := binary.BigEndian.Uint16(payload[0:2])
		dport := binary.BigEndian.Uint16(payload[2:4])
		udpPayload := payload[8:]
		if sport == 53 || dport == 53 {
			c.observeDNSAnswers(udpPayload, now)
		}
	case 6:
		if len(payload) < 20 {
			return
		}
		sport := binary.BigEndian.Uint16(payload[0:2])
		dport := binary.BigEndian.Uint16(payload[2:4])
		dataOffset := int(payload[12]>>4) * 4
		if dataOffset < 20 || len(payload) <= dataOffset {
			return
		}
		body := payload[dataOffset:]
		domain, source := parseDomainProtocol(dport, body)
		if domain != "" {
			c.putFlow(
				flowHintKey{src, sport, dst, dport, "tcp"},
				domainHint{domain, source, now.Add(c.ttl)},
			)
		}
	}
}

func parseDomainProtocol(destinationPort uint16, body []byte) (string, string) {
	if destinationPort == 80 {
		if domain := parseHTTPHost(body); domain != "" {
			return domain, "http_host"
		}
	}
	if len(body) >= 9 && strings.HasPrefix(string(body), "CONNECT ") {
		end := 8
		for end < len(body) && body[end] != ' ' && body[end] != '\r' && body[end] != '\n' {
			end++
		}
		host := string(body[8:end])
		if colon := strings.LastIndexByte(host, ':'); colon >= 0 {
			host = host[:colon]
		}
		if domain := normalizeDomain(host); domain != "" {
			return domain, "proxy_connect"
		}
	}
	if destinationPort == 443 || (len(body) >= 3 && body[0] == 0x16 && body[1] == 0x03) {
		if domain := parseTLSSNI(body); domain != "" {
			return domain, "tls_sni"
		}
	}
	return "", ""
}

func parseHTTPHost(data []byte) string {
	lower := strings.ToLower(string(data))
	for _, prefix := range []string{"host:", "\r\nhost:"} {
		index := strings.Index(lower, prefix)
		if index < 0 {
			continue
		}
		rest := data[index+len(prefix):]
		if end := strings.IndexAny(string(rest), "\r\n"); end >= 0 {
			rest = rest[:end]
		}
		host := strings.TrimSpace(string(rest))
		if colon := strings.LastIndexByte(host, ':'); colon >= 0 && strings.Count(host, ":") == 1 {
			host = host[:colon]
		}
		if domain := normalizeDomain(host); domain != "" {
			return domain
		}
	}
	return ""
}

func parseTLSSNI(data []byte) string {
	if len(data) < 5 || data[0] != 0x16 || data[1] != 0x03 {
		return ""
	}
	recordLen := int(binary.BigEndian.Uint16(data[3:5]))
	if recordLen+5 > len(data) {
		recordLen = len(data) - 5
	}
	handshake := data[5 : 5+recordLen]
	if len(handshake) < 42 || handshake[0] != 1 {
		return ""
	}
	pos := 4 + 2 + 32
	sessionLen := int(handshake[pos])
	pos++
	if pos+sessionLen+2 > len(handshake) {
		return ""
	}
	pos += sessionLen
	cipherLen := int(binary.BigEndian.Uint16(handshake[pos : pos+2]))
	pos += 2 + cipherLen
	if pos >= len(handshake) {
		return ""
	}
	compressionLen := int(handshake[pos])
	pos += 1 + compressionLen
	if pos+2 > len(handshake) {
		return ""
	}
	extLen := int(binary.BigEndian.Uint16(handshake[pos : pos+2]))
	pos += 2
	end := pos + extLen
	if end > len(handshake) {
		end = len(handshake)
	}
	for pos+4 <= end {
		typ := binary.BigEndian.Uint16(handshake[pos : pos+2])
		length := int(binary.BigEndian.Uint16(handshake[pos+2 : pos+4]))
		pos += 4
		if pos+length > end {
			return ""
		}
		if typ == 0 && length >= 5 {
			ext := handshake[pos : pos+length]
			listLen := int(binary.BigEndian.Uint16(ext[0:2]))
			if listLen+2 <= len(ext) {
				p := 2
				for p+3 <= 2+listLen {
					nameType := ext[p]
					nameLen := int(binary.BigEndian.Uint16(ext[p+1 : p+3]))
					p += 3
					if p+nameLen > len(ext) {
						return ""
					}
					if nameType == 0 {
						if domain := normalizeDomain(string(ext[p : p+nameLen])); domain != "" {
							return domain
						}
					}
					p += nameLen
				}
			}
		}
		pos += length
	}
	return ""
}

func (c *flowHintCache) observeDNSAnswers(data []byte, now time.Time) {
	if len(data) < 12 || data[2]&0x80 == 0 {
		return
	}
	qd := int(binary.BigEndian.Uint16(data[4:6]))
	an := int(binary.BigEndian.Uint16(data[6:8]))
	pos := 12
	var question string
	for i := 0; i < qd; i++ {
		name, next, ok := dnsName(data, pos)
		if !ok || next+4 > len(data) {
			return
		}
		if i == 0 {
			question = normalizeDomain(name)
		}
		pos = next + 4
	}
	if question == "" {
		return
	}
	for i := 0; i < an; i++ {
		_, next, ok := dnsName(data, pos)
		if !ok || next+10 > len(data) {
			return
		}
		typ := binary.BigEndian.Uint16(data[next : next+2])
		rdlen := int(binary.BigEndian.Uint16(data[next+8 : next+10]))
		valueStart := next + 10
		if valueStart+rdlen > len(data) {
			return
		}
		var addr string
		if typ == 1 && rdlen == 4 {
			addr = netip.AddrFrom4([4]byte{data[valueStart], data[valueStart+1], data[valueStart+2], data[valueStart+3]}).String()
		} else if typ == 28 && rdlen == 16 {
			var raw [16]byte
			copy(raw[:], data[valueStart:valueStart+16])
			addr = netip.AddrFrom16(raw).String()
		}
		if addr != "" {
			c.putIP(addr, domainHint{question, "dns_response", now.Add(c.ttl)})
		}
		pos = valueStart + rdlen
	}
}

func dnsName(data []byte, start int) (string, int, bool) {
	pos := start
	labels := make([]string, 0, 8)
	for {
		if pos >= len(data) {
			return "", pos, false
		}
		length := int(data[pos])
		pos++
		if length == 0 {
			return strings.Join(labels, "."), pos, true
		}
		if length&0xc0 != 0 {
			if pos >= len(data) {
				return "", pos, false
			}
			return strings.Join(labels, "."), pos + 1, true
		}
		if length > 63 || pos+length > len(data) {
			return "", pos, false
		}
		labels = append(labels, string(data[pos:pos+length]))
		pos += length
	}
}

func (c *flowHintCache) putFlow(key flowHintKey, hint domainHint) {
	c.mu.Lock()
	if _, exists := c.byFlow[key]; !exists {
		c.order = append(c.order, key)
	}
	c.byFlow[key] = hint
	for len(c.order) > c.max {
		oldest := c.order[0]
		c.order = c.order[1:]
		delete(c.byFlow, oldest)
	}
	callback := c.onHint
	c.mu.Unlock()
	if callback != nil {
		callback(key, hint)
	}
}

func (c *flowHintCache) putIP(ip string, hint domainHint) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, exists := c.byIP[ip]; !exists {
		c.ipOrder = append(c.ipOrder, ip)
	}
	c.byIP[ip] = hint
	for len(c.ipOrder) > c.max {
		oldest := c.ipOrder[0]
		c.ipOrder = c.ipOrder[1:]
		delete(c.byIP, oldest)
	}
}
