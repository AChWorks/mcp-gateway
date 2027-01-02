package main

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"net/url"
	"strings"

	"github.com/xtls/xray-core/common/platform/filesystem"
)

// The engine accepts inline profiles only. Keep this process-wide hook
// immutable across concurrent imports, including libXray's buildability pass.
func init() {
	filesystem.NewFileReader = func(string) (io.ReadCloser, error) { return nil, unsafe }
}

// A pasted client profile is data, never an Xray configuration to execute.
// Validate before libXray's Build (which can read certificate files), and
// again after projection (URI transport options can include nested JSON).
func portable(value any) bool {
	switch v := value.(type) {
	case []any:
		for _, child := range v {
			if !portable(child) {
				return false
			}
		}
	case object:
		seen := map[string]bool{}
		for key, child := range v {
			k := strings.ToLower(key)
			if seen[k] {
				return false
			}
			seen[k] = true
			if child == nil || child == "" || child == false {
				continue
			}
			if localDirective(key) || !portable(child) {
				return false
			}
		}
	}
	return true
}

func localDirective(key string) bool {
	switch strings.ToUpper(key) {
	case "MASTERKEYLOG", "CERTIFICATEFILE", "KEYFILE", "SCRIPT", "DIALERPROXY", "PROXYSETTINGS", "SOCKOPT", "SENDTHROUGH", "REVERSE", "FALLBACKS", "TUN", "TARGETSTRATEGY", "EXTERNALPROXY":
		return true
	}
	return false
}

// Inspect embedded transport JSON before the library builds it. Scan each
// key, even when repeated fields would collapse in a map.
func validateTransport(raw string) error {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	d := json.NewDecoder(strings.NewReader(raw))
	d.UseNumber()
	for {
		token, err := d.Token()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return invalid
		}
		if k, ok := token.(string); ok && localDirective(k) && strings.HasPrefix(strings.TrimLeft(raw[d.InputOffset():], " \t\r\n"), ":") {
			value, err := d.Token()
			if err != nil {
				return invalid
			}
			if value != nil && value != false && value != "" {
				return unsafe
			}
		}
	}
}

// libXray accepts case-insensitive URI keys and legacy VMess QR data
// with either an object or a JSON-encoded string for each transport.
func validateShareOptions(link string) error {
	body, _, _ := strings.Cut(link, "#")
	main, query, _ := strings.Cut(body, "?")
	for pair := range strings.SplitSeq(strings.TrimPrefix(query, "?"), "&") {
		key, value, _ := strings.Cut(pair, "=")
		key, _ = url.PathUnescape(key)
		if !strings.EqualFold(key, "extra") && !strings.EqualFold(key, "fm") {
			continue
		}
		decoded, err := url.QueryUnescape(value)
		if err != nil {
			return invalid
		}
		if err := validateTransport(decoded); err != nil {
			return err
		}
	}
	qr, legacy := strings.CutPrefix(main, "vmess://")
	if !legacy || strings.Contains(qr, "@") {
		return nil
	}
	qr = strings.NewReplacer("-", "+", "_", "/", " ", "", "\t", "").Replace(strings.TrimRight(strings.TrimSpace(qr), "/"))
	data, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(qr, "="))
	if err != nil {
		return invalid
	}
	var fields struct{ Extra, FM json.RawMessage }
	if json.Unmarshal([]byte(strings.TrimPrefix(string(data), "\ufeff")), &fields) != nil {
		return invalid
	}
	for _, field := range []json.RawMessage{fields.Extra, fields.FM} {
		var option string
		if json.Unmarshal(field, &option) != nil {
			option = string(field)
		}
		if err := validateTransport(option); err != nil {
			return err
		}
	}
	return nil
}
