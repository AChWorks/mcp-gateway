package main

import (
	"encoding/json"
	"errors"
	"net/url"
	"strconv"
	"strings"

	"github.com/xtls/libxray/share"
)

type object = map[string]any
type profile struct {
	Outbound object
	Protocol string
	Name     string
}

var invalid = errors.New("invalid")
var unsafe = errors.New("unsafe")
var mismatch = errors.New("mismatch")
var ambiguous = errors.New("ambiguous")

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
			switch k {
			case "masterkeylog", "certificatefile", "keyfile", "script", "dialerproxy", "proxysettings", "sockopt", "sendthrough", "reverse", "fallbacks", "tun", "targetstrategy", "externalproxy":
				return false
			}
			if !portable(child) {
				return false
			}
		}
	}
	return true
}

func family(protocol string) string {
	switch protocol {
	case "http", "socks", "wireguard":
		return protocol
	case "vless", "vmess", "trojan", "shadowsocks", "hysteria":
		return "xray"
	}
	return ""
}

func selectOutbound(raw string) (string, error) {
	var doc object
	if json.Unmarshal([]byte(raw), &doc) != nil {
		return "", invalid
	}
	items, ok := doc["outbounds"].([]any)
	if !ok {
		items = []any{doc}
	}
	var selected object
	for _, item := range items {
		out, _ := item.(object)
		proto, _ := out["protocol"].(string)
		if family(proto) == "" {
			continue
		}
		if selected != nil {
			return "", ambiguous
		}
		selected = out
	}
	if selected == nil {
		return "", invalid
	}
	if !portable(selected) {
		return "", unsafe
	}
	b, _ := json.Marshal(object{"outbounds": []object{selected}})
	return string(b), nil
}

func proxyURL(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.RawQuery != "" || (u.Path != "" && u.Path != "/") {
		return "", invalid
	}
	port, err := strconv.ParseUint(u.Port(), 10, 16)
	if err != nil || port == 0 {
		return "", invalid
	}
	user := u.User.Username()
	pass, _ := u.User.Password()
	proto := strings.TrimSuffix(u.Scheme, "5")
	out := object{"protocol": proto, "tag": u.Fragment, "settings": object{"address": u.Hostname(), "port": port, "user": user, "pass": pass}}
	b, _ := json.Marshal(object{"outbounds": []object{out}})
	return string(b), nil
}

func parse(raw, hint string) (p profile, err error) {
	// Never propagate parser messages or recovered values containing user input.
	defer func() {
		if recover() != nil {
			p = profile{}
			err = invalid
		}
	}()
	raw = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(raw), "\ufeff"))
	for strings.HasPrefix(raw, "#") || strings.HasPrefix(raw, ";") {
		_, raw, _ = strings.Cut(raw, "\n")
		raw = strings.TrimSpace(raw)
	}
	if (hint == "http" || hint == "socks") && !strings.Contains(raw, "://") && !strings.HasPrefix(raw, "{") {
		raw = hint + "://" + raw
	}
	if scheme, rest, ok := strings.Cut(raw, "://"); ok && !strings.ContainsAny(scheme, "{[ \t\r\n") {
		raw = strings.ToLower(scheme) + "://" + rest
	}
	xrayJSON := strings.HasPrefix(raw, "{")
	switch {
	case xrayJSON:
		raw, err = selectOutbound(raw)
	case strings.HasPrefix(raw, "http://"):
		raw, err = proxyURL(raw)
	case strings.HasPrefix(strings.ToLower(raw), "[interface]"):
		// No wg-quick execution. libXray projects peers to separate outbounds.
	case strings.ContainsAny(raw, "\r\n"):
		return p, ambiguous
	default:
		scheme, _, ok := strings.Cut(raw, "://")
		if !ok {
			return p, invalid
		}
		switch strings.ToLower(scheme) {
		case "vless", "vmess", "ss", "trojan", "hysteria2", "hy2", "wg", "wireguard", "socks", "socks5":
		default:
			return p, invalid
		}
	}
	if err != nil {
		return p, err
	}
	data, err := share.ConvertShareLinksToXrayJson(raw, "")
	if err != nil {
		return p, invalid
	}
	var parsed struct{ Outbounds []object }
	if json.Unmarshal(data, &parsed) != nil || len(parsed.Outbounds) == 0 {
		return p, invalid
	}
	if strings.HasPrefix(strings.ToLower(raw), "[interface]") {
		if strings.Count(strings.ToLower(raw), "[peer]") != len(parsed.Outbounds) {
			return p, invalid
		}
		// libXray projects one node per Peer. Restore the interface's full
		// peer set, preserving AllowedIPs, PSKs and endpoints for routing.
		var peers []any
		for _, out := range parsed.Outbounds {
			if out["protocol"] != "wireguard" {
				return p, invalid
			}
			settings := out["settings"].(object)
			peers = append(peers, settings["peers"].([]any)...)
		}
		parsed.Outbounds[0]["settings"].(object)["peers"] = peers
		parsed.Outbounds = parsed.Outbounds[:1]
	}
	if len(parsed.Outbounds) != 1 {
		return p, ambiguous
	}
	out := parsed.Outbounds[0]
	proto, _ := out["protocol"].(string)
	if family(proto) == "" {
		return p, invalid
	}
	if hint != "" && hint != "auto" && hint != family(proto) && !(hint == "xray" && xrayJSON) {
		return p, mismatch
	}
	settings, _ := out["settings"].(object)
	if settings == nil {
		return p, invalid
	}
	if proto == "wireguard" {
		settings["noKernelTun"] = true
	}
	if !portable(out) {
		return p, unsafe
	}
	name, _ := out["tag"].(string)
	// Keep only the isolated outbound, never arbitrary routing, logs or listeners.
	out["tag"] = "relay"
	return profile{out, proto, name}, nil
}
