package blocklist

import (
	"encoding/json"
	"net"
	"strings"
)

// parseEntries extracts valid CIDR/IP entries from the raw blocklist body.
// It handles all common plain-text blocklist formats:
//   - CIDR notation (e.g. "1.2.3.0/24")
//   - Bare IPv4/IPv6 addresses (auto-promoted to /32 or /128)
//   - Inline comments after ";", "#", or whitespace
//   - Blank lines
//
// Lines that do not parse as a CIDR or IP after comment stripping are
// silently skipped — blocklist feeds occasionally contain descriptive
// text or headers that are not addresses.
func parseEntries(body []byte) []net.IPNet {
	var entries []net.IPNet
	for _, line := range strings.Split(string(body), "\n") {
		cidr := extractEntry(line)
		if cidr == "" {
			continue
		}
		_, ipnet, err := net.ParseCIDR(cidr)
		if err != nil {
			continue
		}
		entries = append(entries, *ipnet)
	}
	return entries
}

// parseJSONEntries extracts CIDR entries from a JSON Lines (NDJSON) body
// where each line is a JSON object with a "cidr" field. This is the
// format used by Spamhaus DROP feeds (drop_v4.json, drop_v6.json):
//
//	{"cidr":"1.2.3.0/24","sblid":"SBL123456","rir":"apnic"}
//
// Lines that are blank, not valid JSON, or lack a parseable "cidr"
// field are silently skipped.
func parseJSONEntries(body []byte) []net.IPNet {
	var entries []net.IPNet
	for _, line := range strings.Split(string(body), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var obj struct {
			CIDR string `json:"cidr"`
		}
		if err := json.Unmarshal([]byte(line), &obj); err != nil {
			continue
		}
		if obj.CIDR == "" {
			continue
		}
		_, ipnet, err := net.ParseCIDR(obj.CIDR)
		if err != nil {
			continue
		}
		entries = append(entries, *ipnet)
	}
	return entries
}

// extractEntry returns the CIDR or bare-IP portion of a line, or "" if
// the line contains no usable entry. Comment characters ";" and "#"
// and any text after the first whitespace are stripped. A bare IP is promoted to a /32
// (IPv4) or /128 (IPv6) CIDR so cidranger can store it uniformly.
func extractEntry(line string) string {
	line = strings.TrimSpace(line)
	if line == "" {
		return ""
	}
	for _, sep := range []string{";", "#"} {
		if i := strings.Index(line, sep); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
	}
	if line == "" {
		return ""
	}
	// Anything after the first run of whitespace is a comment ("1.2.3.4 comment").
	line = strings.Fields(line)[0]
	if strings.Contains(line, "/") {
		return line
	}
	ip := net.ParseIP(line)
	if ip == nil {
		return ""
	}
	if ipv4 := ip.To4(); ipv4 != nil {
		return ipv4.String() + "/32"
	}
	return line + "/128"
}
