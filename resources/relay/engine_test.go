package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/platform/filesystem"
	"github.com/xtls/xray-core/core"
)

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func free(t *testing.T) int {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	check(t, err)
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

// Go caches the system trust pool once per test binary, including -count runs.
var testCert tls.Certificate
var testItems object

func certificate(t *testing.T) (tls.Certificate, object) {
	if len(testCert.Certificate) > 0 {
		return testCert, testItems
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	pub := &priv.PublicKey
	check(t, err)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"relay.test"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("192.0.2.41")}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, template, template, pub, priv)
	check(t, err)
	key, err := x509.MarshalPKCS8PrivateKey(priv)
	check(t, err)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key})
	ca := t.TempDir() + "/ca.pem"
	check(t, os.WriteFile(ca, certPEM, 0600))
	t.Setenv("SSL_CERT_FILE", ca)
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	check(t, err)
	testCert = pair
	testItems = object{"certificate": strings.Split(string(certPEM), "\n"), "key": strings.Split(string(keyPEM), "\n")}
	return testCert, testItems
}

func TestRelayTraffic(t *testing.T) {
	cert, items := certificate(t)
	origin := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Consume the entire request before starting the HTTP/1.1 response.
		data, err := io.ReadAll(r.Body)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Write(data)
	}))
	// Stall only the next handshake. All normal transfers must still
	// complete once, including traffic after the delayed probe is canceled.
	var stall atomic.Bool
	origin.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		if stall.Swap(false) {
			select {
			case <-hello.Context().Done():
			case <-time.After(4 * time.Second):
				return nil, fmt.Errorf("handshake stalled")
			}
		}
		return nil, nil
	}}
	origin.StartTLS()
	defer origin.Close()
	host := "127.0.0.1"
	port := origin.Listener.Addr().(*net.TCPAddr).Port
	const id = "01f20865-27c2-463d-bf9a-b28f78da78af"
	account := []object{{"user": "demo", "pass": "abc"}}
	serverKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	check(t, err)
	clientKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	check(t, err)
	b64 := base64.StdEncoding.EncodeToString
	wg := object{"secretKey": b64(serverKey.Bytes()), "address": []string{"10.33.0.1"}, "noKernelTun": true, "peers": []object{{"publicKey": b64(clientKey.PublicKey().Bytes()), "allowedIPs": []string{"10.33.0.2/32"}}}}
	wgText := "[Interface]\nPrivateKey = " + b64(clientKey.Bytes()) + "\nAddress = 10.33.0.2/32\n[Peer]\nPublicKey = " + b64(serverKey.PublicKey().Bytes()) + "\nAllowedIPs = 0.0.0.0/0\nEndpoint = 127.0.0.1:PORT"
	cases := []struct {
		proto    string
		settings object
		raw      string
		secure   bool
	}{
		{"socks", object{"auth": "password", "users": account}, "socks5://demo:abc@127.0.0.1:PORT#Local", false},
		{"socks", object{}, "socks5://127.0.0.1:PORT", false},
		{"http", object{"users": account}, "http://demo:abc@127.0.0.1:PORT", false},
		{"vless", object{"decryption": "none", "users": []object{{"id": id}}}, "vless://" + id + "@127.0.0.1:PORT?encryption=none&security=none&type=tcp#Relay", false},
		{"vless", object{"decryption": "none", "users": []object{{"id": id}}}, "vless://" + id + "@127.0.0.1:PORT?encryption=none&security=tls&type=ws&path=%2Fgateway&sni=relay.test", true},
		{"vmess", object{"users": []object{{"id": id}}}, "vmess://" + id + "@127.0.0.1:PORT?security=none&type=tcp", false},
		{"trojan", object{"users": []object{{"password": "abc"}}}, "trojan://abc@127.0.0.1:PORT?security=tls&sni=relay.test", true},
		{"shadowsocks", object{"method": "aes-128-gcm", "password": "demo"}, "ss://" + base64.RawURLEncoding.EncodeToString([]byte("aes-128-gcm:demo")) + "@127.0.0.1:PORT", false},
		{"hysteria", object{"version": 2, "users": []object{{"auth": "abc"}}}, "hy2://abc@127.0.0.1:PORT?sni=relay.test", true},
		{"wireguard", wg, strings.Replace(wgText, "[Peer]", "# [Peer] settings\n[Peer]", 1), false},
		{"wireguard", wg, "wg://" + url.PathEscape(b64(clientKey.Bytes())) + "@127.0.0.1:PORT?publickey=" + url.QueryEscape(b64(serverKey.PublicKey().Bytes())) + "&address=10.33.0.2", false},
		{"http", object{}, `{"inbounds":[{"listen":"0.0.0.0"}],"outbounds":[{"protocol":"http","settings":{"servers":[{"address":"127.0.0.1","port":PORT}]}},{"protocol":"freedom"}]}`, false},
	}
	for _, tc := range cases {
		t.Run(tc.proto, func(t *testing.T) {
			peerPort := free(t)
			if tc.proto == "wireguard" || tc.proto == "hysteria" {
				l, err := net.ListenPacket("udp4", "127.0.0.1:0")
				check(t, err)
				peerPort = l.LocalAddr().(*net.UDPAddr).Port
				check(t, l.Close())
			}
			inbound := object{"protocol": tc.proto, "listen": host, "port": peerPort, "settings": tc.settings}
			if tc.secure {
				tc.raw += fmt.Sprintf("&pcs=%x", sha256.Sum256(cert.Certificate[0]))
				stream := object{"security": "tls", "tlsSettings": object{"certificates": []object{items}}}
				if tc.proto == "vless" {
					stream["network"] = "ws"
					stream["wsSettings"] = object{"path": "/gateway"}
				}
				if tc.proto == "hysteria" {
					stream["network"] = "hysteria"
					stream["hysteriaSettings"] = object{"version": 2}
				}
				inbound["streamSettings"] = stream
			}
			cfg, _ := json.Marshal(object{"log": object{"loglevel": "none"}, "inbounds": []object{inbound}, "outbounds": []object{{"protocol": "direct", "settings": object{"redirect": origin.Listener.Addr().String(), "firewall": []object{{"action": "allow", "ip": []string{"127.0.0.1", "192.0.2.41"}, "port": port}, {"action": "block"}}}}}})
			peer, err := core.StartInstance("json", cfg)
			check(t, err)
			defer peer.Close()
			e := engine{live: map[string]*running{}}
			r := route{"one", free(t), strings.Repeat("a", 64), strings.ReplaceAll(tc.raw, "PORT", strconv.Itoa(peerPort)), "auto"}
			defer e.close(r.Generation)
			if strings.HasPrefix(tc.raw, "{") {
				if _, err := parse(r.Config, "auto"); err != nil {
					t.Fatal("auto-detect Xray JSON", err)
				}
				r.Hint = "xray"
			}
			reply := e.handle(request{Action: "stage", Route: r, Host: "192.0.2.41", Port: port})
			if reply.Code != "ok" || reply.Protocol != tc.proto {
				t.Fatalf("stage %s, protocol %s", reply.Code, reply.Protocol)
			}
			if strings.HasPrefix(tc.raw, "[Interface]") && reply.Name != "" {
				t.Fatal("use a distinct generated name for each unnamed WireGuard file")
			}
			if !e.sync([]route{r}) {
				t.Fatal("reconcile")
			}
			ready := func(route route) bool {
				return e.handle(request{Action: "ready", Route: route}).Code == "ok"
			}
			if !ready(r) || ready(route{Generation: r.Generation, Port: r.Port + 1}) || ready(route{Generation: "old", Port: r.Port}) {
				t.Fatal("readiness must match both generation and port")
			}
			if strings.HasPrefix(tc.raw, "http://") {
				stall.Store(true)
				reply := e.handle(request{Action: "test", Route: r, Host: "192.0.2.41", Port: port})
				if reply.Code != "ok" || stall.Load() {
					t.Fatal("did not recover from a stalled TLS handshake", reply.Code)
				}
			}
			payload := bytes.Repeat([]byte("Gateway\x00"), 32768)
			doVia := func(r route) error {
				u, _ := url.Parse(fmt.Sprintf("socks5://gateway:%s@127.0.0.1:%d", r.Password, r.Port))
				c := http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(u), DisableKeepAlives: true}, Timeout: 5 * time.Second}
				resp, err := c.Post(strings.Replace(origin.URL, "127.0.0.1", "192.0.2.41", 1), "application/octet-stream", bytes.NewReader(payload))
				if err != nil {
					return err
				}
				defer resp.Body.Close()
				b, err := io.ReadAll(resp.Body)
				if err != nil || !bytes.Equal(b, payload) {
					return fmt.Errorf("echo mismatch %d", len(b))
				}
				return nil
			}
			do := func() error { return doVia(r) }
			check(t, do())
			if tc.proto == "wireguard" {
				alt := route{"two", free(t), strings.Repeat("b", 64), r.Config, "auto"}
				stage := func(host string) string {
					// A same-key peer throttles handshake initiations at 50/s.
					time.Sleep(35 * time.Millisecond)
					return e.handle(request{Action: "stage", Route: alt, Host: host, Port: port}).Code
				}
				if stage("192.0.2.41") != "ok" || e.live["two"].instance != e.live["one"].instance {
					t.Fatal("identical WireGuard outbound displaced the first session")
				}
				wrong := alt
				wrong.Password = r.Password
				if probe(wrong, "192.0.2.41", port) == "ok" {
					t.Fatal("sibling listener accepted the wrong credential")
				}
				e.handle(request{Action: "discard", Route: alt})
				check(t, do())
				if strings.HasPrefix(alt.Config, "[Interface]") {
					alt.Config += "\nPersistentKeepalive = 25"
					// Two textual addresses for the same loopback peer.
					alt.Config = strings.Replace(alt.Config, "127.0.0.1:", "[::ffff:127.0.0.1]:", 1)
				} else {
					alt.Config += "&mtu=1320"
				}
				// The upstream is live, but the TLS certificate lacks this IP.
				if code := stage("192.0.2.42"); code != "certificate" {
					t.Fatal("expected rejected TLS stage", code)
				}
				time.Sleep(35 * time.Millisecond)
				check(t, do())
				if stage("192.0.2.41") != "ok" || e.live["two"].instance == e.live["one"].instance {
					t.Fatal("different WireGuard settings did not stage independently")
				}
				e.handle(request{Action: "discard", Route: alt})
				time.Sleep(35 * time.Millisecond)
				check(t, do())
				// Stage a DB winner. A competing edit loses and is discarded
				// after handshaking but before the winner is promoted.
				if stage("192.0.2.41") != "ok" {
					t.Fatal("winner stage")
				}
				winner := alt
				alt = route{"three", free(t), strings.Repeat("c", 64), r.Config, "auto"}
				if strings.HasPrefix(alt.Config, "[Interface]") {
					alt.Config += "\nPersistentKeepalive = 15"
				} else {
					alt.Config += "&mtu=1300"
				}
				if stage("192.0.2.41") != "ok" {
					t.Fatal("competing stage")
				}
				e.handle(request{Action: "discard", Route: alt})
				if !e.sync([]route{winner}) {
					t.Fatal("promote winner")
				}
				time.Sleep(35 * time.Millisecond)
				check(t, doVia(winner))
				// After disabling an active alias that owned the last
				// handshake, the remaining active listener must work again.
				if stage("192.0.2.41") != "ok" || !e.sync([]route{winner, alt}) {
					t.Fatal("active alias")
				}
				check(t, doVia(alt))
				if !e.sync([]route{winner}) {
					t.Fatal("remove active alias")
				}
				time.Sleep(35 * time.Millisecond)
				check(t, doVia(winner))
				time.Sleep(35 * time.Millisecond)
			}
			if !e.sync([]route{}) || ready(r) || !e.sync([]route{r}) {
				t.Fatal("restore")
			}
			check(t, do())
			peer.Close()
			if do() == nil {
				t.Fatal("reached origin after peer outage")
			}
		})
	}
}

func TestImportWithComments(t *testing.T) {
	p, err := parse("\ufeff# comment\n ; more\n HTTP://127.0.0.1:8080#Example", "auto")
	if err != nil || p.Protocol != "http" || p.Name != "Example" {
		t.Fatal("scheme normalization changed profile", err)
	}
}

func TestKeepConnectionLinksOutOfNames(t *testing.T) {
	const first = "http://127.0.0.1:8080#Home"
	for _, separator := range []string{"\n", "\r\n", "\r"} {
		if _, err := parse(first+separator+"http://test:pass@127.0.0.1:8081", "auto"); err != ambiguous {
			t.Fatal("expected ambiguous HTTP links")
		}
	}
	for _, raw := range []string{
		first + "%0Ahttp%3A%2F%2Ftest%3Apass%40127.0.0.1%3A8081",
		first + " socks5://test:pass@127.0.0.1:8081",
		`{"protocol":"http","tag":"socks5://test:pass@127.0.0.1:8081","settings":{"address":"127.0.0.1","port":8080}}`,
	} {
		p, err := parse(raw, "auto")
		if err != nil || p.Name != "" {
			t.Fatal("expected generated display name", err)
		}
	}
}

func TestTransportPreflight(t *testing.T) {
	if _, err := filesystem.NewFileReader("fixture"); err != unsafe {
		t.Fatal("expected an inline-only engine")
	}
	for _, option := range []string{
		`{"script":"fixture.lua"}`,
		`{"settings":{"certificateFile":"fixture.pem"}}`,
		`{"settings":{"keyFile":"fixture.key"}}`,
	} {
		for _, key := range []string{"Extra", "fm"} {
			if err := validateShareOptions("vless://fixture?" + key + "=" + url.QueryEscape(option)); err != unsafe {
				t.Fatal("transport JSON must be checked before conversion", err)
			}
			for _, value := range []any{option, json.RawMessage(option)} {
				body, err := json.Marshal(object{key: value})
				check(t, err)
				if err := validateShareOptions("vmess://" + base64.RawURLEncoding.EncodeToString(body)); err != unsafe {
					t.Fatal("QR transport must be checked before conversion", err)
				}
			}
		}
	}
	check(t, validateShareOptions("vless://fixture?type=xhttp&extra="+url.QueryEscape(`{"headers":{"X-Test":"value"}}`)))
}

func TestInvalidInputs(t *testing.T) {
	for _, raw := range []string{
		`{"protocol":"direct"}`, `{"protocol":"http","streamSettings":{"tlsSettings":{"masterKeyLog":"/tmp/file"}}}`,
		`{"outbounds":[{"protocol":"socks"},{"protocol":"http"}]}`, "http://user:secret@host:0", "vless://broken", "socks5://demo:abc@127.0.0.1:8080\nsocks5://127.0.0.1:8081",
	} {
		if _, err := parse(raw, "auto"); err == nil {
			t.Fatal("unexpected import")
		}
	}
	for _, hint := range []string{"wireguard", "xray"} {
		if _, err := parse("http://127.0.0.1:8080", hint); err != mismatch {
			t.Fatal("type mismatch", hint)
		}
	}
}
