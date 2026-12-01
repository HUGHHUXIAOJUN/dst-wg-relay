package dnsproxy

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"
)

func buildTestDNSQuery(id uint16, fqdn string) []byte {
	pkt := make([]byte, 12)
	binary.BigEndian.PutUint16(pkt[0:2], id)
	binary.BigEndian.PutUint16(pkt[2:4], 0x0100) // standard query with RD
	binary.BigEndian.PutUint16(pkt[4:6], 1)

	for _, part := range splitNonEmpty(fqdn) {
		pkt = append(pkt, byte(len(part)))
		pkt = append(pkt, part...)
	}
	pkt = append(pkt, 0)                      // root label
	pkt = append(pkt, 0, 1, 0, 1)             // QTYPE=A, QCLASS=IN
	return pkt
}

func splitNonEmpty(s string) []string {
	var out []string
	start := 0
	for i := 0; i <= len(s); i++ {
		if i == len(s) || s[i] == '.' {
			if i > start {
				out = append(out, s[start:i])
			}
			start = i + 1
		}
	}
	return out
}

func TestParseQueryAndExtractARecord(t *testing.T) {
	req := buildTestDNSQuery(0x1234, "lobby-v2-us.klei.com")
	domain, qEnd, err := ParseQueryDomain(req)
	if err != nil {
		t.Fatalf("ParseQueryDomain: %v", err)
	}
	if domain != "lobby-v2-us.klei.com" {
		t.Fatalf("unexpected domain: %s", domain)
	}
	if qEnd != len(req) {
		t.Fatalf("unexpected qEnd=%d len=%d", qEnd, len(req))
	}

	refused := BuildErrorResponse(req, qEnd, rcodeRefused)
	if refused[3]&0x0F != rcodeRefused || refused[2]&0x80 == 0 {
		t.Fatalf("unexpected refused flags: %02x %02x", refused[2], refused[3])
	}

	// Build response appending one A record using compression pointer 0xC00C -> question QNAME
	resp := make([]byte, len(req))
	copy(resp, req)
	resp[2] = 0x81
	resp[3] = 0x80
	binary.BigEndian.PutUint16(resp[6:8], 1) // ANCOUNT=1
	resp = append(resp,
		0xC0, 0x0C, // pointer to QNAME at offset 12
		0x00, 0x01, // TYPE A
		0x00, 0x01, // CLASS IN
		0x00, 0x00, 0x01, 0x2C, // TTL 300s
		0x00, 0x04, // RDLEN 4
		54, 12, 34, 56,
	)

	ips, ttl := ExtractResolvedIPv4s(resp)
	if len(ips) != 1 || ips[0] != netip.MustParseAddr("54.12.34.56") {
		t.Fatalf("unexpected ips: %v", ips)
	}
	if ttl != 300*time.Second {
		t.Fatalf("unexpected ttl: %v", ttl)
	}
}
