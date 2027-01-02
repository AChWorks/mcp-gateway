package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net"
	"strconv"
	"sync"
	"time"

	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/proxy/wireguard"
	"golang.org/x/net/proxy"
	"google.golang.org/protobuf/proto"
)

// One process, independent core instances. Each has exactly one outbound,
// so an unmatched rule or a failed route cannot select a sibling or Direct.
type route struct {
	Generation             string
	Port                   int
	Password, Config, Hint string
}
type running struct {
	instance     *core.Instance
	wg           *wgSession
	port         int
	pendingUntil time.Time
}
type engine struct {
	mu   sync.Mutex
	live map[string]*running
}

func (e *engine) start(r route, p profile) (s *running, err error) {
	defer func() {
		if recover() != nil {
			err = invalid
		}
	}()
	if len(r.Password) != 64 || r.Port < 1024 || r.Port > 65535 || r.Generation == "" {
		return nil, invalid
	}
	config, _ := json.Marshal(object{
		"log": object{"loglevel": "none", "access": "none", "error": "none"},
		"inbounds": []object{{"tag": r.Generation, "protocol": "socks", "listen": "127.0.0.1", "port": r.Port,
			"settings": object{"auth": "password", "users": []object{{"user": "gateway", "pass": r.Password}}}}},
		"outbounds": []object{p.Outbound},
	})
	cfg, err := core.LoadConfig("json", bytes.NewReader(config))
	if err != nil || len(cfg.Inbound) != 1 || len(cfg.Outbound) != 1 {
		return nil, invalid
	}
	s = &running{port: r.Port}
	if p.Protocol == "wireguard" {
		// A second device with the same identity can take over the peer's
		// session. Equal effective outbounds need only a new authenticated
		// listener, even when the source text or format differs.
		out := cfg.Outbound[0]
		for _, current := range e.live {
			if current.wg != nil && proto.Equal(current.wg.outbound, out) {
				s.instance, s.wg = current.instance, current.wg
				return s, core.AddInboundHandler(s.instance, cfg.Inbound[0])
			}
		}
		msg, err := out.ProxySettings.GetInstance()
		device, ok := msg.(*wireguard.DeviceConfig)
		if err != nil || !ok || !device.NoKernelTun {
			return nil, invalid
		}
		s.wg = &wgSession{outbound: out, device: device}
	}
	s.instance, err = core.New(cfg)
	if err != nil {
		return nil, err
	}
	if err = s.instance.Start(); err != nil {
		s.instance.Close()
		return nil, err
	}
	return s, nil
}

func (e *engine) open(r route, p profile, pending bool) error {
	if _, ok := e.live[r.Generation]; ok {
		return errors.New("duplicate")
	}
	s, err := e.start(r, p)
	if err != nil {
		return errors.New("start")
	}
	if pending {
		s.pendingUntil = time.Now().Add(2 * time.Minute)
	}
	e.live[r.Generation] = s
	return nil
}

func (e *engine) close(key string) {
	s := e.live[key]
	if s == nil {
		return
	}
	delete(e.live, key)
	if s.wg != nil {
		for _, other := range e.live {
			if other.instance == s.instance {
				s.instance.Inbound.RemoveHandler(s.instance.Ctx, key)
				return
			}
		}
	}
	s.instance.Close()
	if s.wg != nil {
		for _, other := range e.live {
			// Removing an old active route should not disturb a freshly tested
			// replacement. An abandoned contender may displace even a pending
			// winner, whose repair must wait until its probe has completed.
			if other.wg != nil && (!s.pendingUntil.IsZero() || other.pendingUntil.IsZero()) && s.wg.overlaps(other.wg) {
				other.wg.refresh = true
			}
		}
	}
}

type wgSession struct {
	outbound *core.OutboundHandlerConfig
	device   *wireguard.DeviceConfig
	refresh  bool
}

func (s *wgSession) overlaps(other *wgSession) bool {
	if s.device.SecretKey != other.device.SecretKey {
		return false
	}
	for _, a := range s.device.Peers {
		for _, b := range other.device.Peers {
			// Endpoint names and addresses can change without a new peer identity.
			if a.PublicKey == b.PublicKey {
				return true
			}
		}
	}
	return false
}

// A changed candidate can complete a WireGuard handshake but fail TLS or
// lose the DB race. Rearm the affected outbound for a fresh handshake.
// Keep its original listeners and credentials, and leave siblings alone.
func (e *engine) restorePeers() bool {
	ok := true
	for _, s := range e.live {
		if s.wg == nil || !s.wg.refresh || !s.pendingUntil.IsZero() {
			continue
		}
		s.wg.refresh = false
		coreInstance := s.instance
		coreInstance.Outbound.RemoveHandler(coreInstance.Ctx, s.wg.outbound.Tag)
		if err := core.AddOutboundHandler(coreInstance, s.wg.outbound); err != nil {
			// Fail closed and let the next snapshot recreate these listeners.
			for k, other := range e.live {
				if other.instance == coreInstance {
					delete(e.live, k)
				}
			}
			coreInstance.Close()
			ok = false
		}
	}
	return ok
}

// Full snapshots come from a serialized DB read. Uncommitted stages are
// leased so a periodic snapshot cannot interrupt a test or a DB commit.
func (e *engine) sync(routes []route) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	keep := map[string]bool{}
	for _, r := range routes {
		keep[r.Generation] = true
	}
	for key, s := range e.live {
		if !keep[key] && !time.Now().Before(s.pendingUntil) {
			e.close(key)
		}
	}
	ok := true
	for _, r := range routes {
		if s := e.live[r.Generation]; s != nil {
			if s.port != r.Port {
				ok = false
				continue
			}
			s.pendingUntil = time.Time{}
			continue
		}
		p, err := parse(r.Config, r.Hint)
		if err != nil || e.open(r, p, false) != nil {
			ok = false
		}
	}
	return e.restorePeers() && ok
}

type request struct {
	Action string
	Route  route
	Routes []route
	Host   string
	Port   int
}
type result struct {
	Code     string
	Protocol string
	Name     string
}

func (e *engine) handle(q request) (reply result) {
	defer func() {
		if recover() != nil {
			reply = result{Code: "invalid"}
		}
	}()
	r := q.Route
	switch q.Action {
	case "sync":
		if q.Routes == nil || !e.sync(q.Routes) {
			return result{Code: "sync"}
		}
		return result{Code: "ok"}
	case "test", "ready":
		e.mu.Lock()
		current := e.live[r.Generation]
		e.mu.Unlock()
		if current == nil || current.port != r.Port {
			return result{Code: "missing"}
		}
		if q.Action == "ready" {
			return result{Code: "ok"}
		}
		return result{Code: probe(r, q.Host, q.Port)}
	case "stage":
		p, err := parse(r.Config, r.Hint)
		if err != nil {
			return result{Code: err.Error()}
		}
		reply = result{"start", p.Protocol, p.Name}
		e.mu.Lock()
		err = e.open(r, p, true)
		e.mu.Unlock()
		if err != nil {
			return reply
		}
		reply.Code = probe(r, q.Host, q.Port)
		if reply.Code == "ok" {
			return reply
		}
	case "discard":
		reply.Code = "ok"
	default:
		return result{Code: "invalid"}
	}
	e.mu.Lock()
	if s := e.live[r.Generation]; s != nil && !s.pendingUntil.IsZero() {
		e.close(r.Generation)
		e.restorePeers()
	}
	e.mu.Unlock()
	return reply
}

// Probe a real TLS endpoint without application credentials. Pin the IP
// before the SOCKS request, just like the Gateway HTTP and SSH consumers.
func probe(r route, host string, port int) string {
	if host == "" || port < 1 || port > 65535 {
		return "endpoint"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil || len(ips) == 0 {
		return "dns"
	}
	dial, err := proxy.SOCKS5("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(r.Port)), &proxy.Auth{User: "gateway", Password: r.Password}, &net.Dialer{})
	if err != nil {
		return "start"
	}
	// Only the credential-free handshake is safe to repeat. Keep the slow
	// attempt alive so a slow but working route still gets the full budget.
	results := make(chan string, 2)
	attempt := func(offset int) {
		results <- probeAddresses(ctx, dial.(proxy.ContextDialer), host, port, ips, offset)
	}
	go attempt(0)
	retry := time.NewTimer(2 * time.Second)
	defer retry.Stop()
	next := retry.C
	completed := 0
	for {
		select {
		case <-ctx.Done():
			return "timeout"
		case <-next:
			go attempt(1)
			next = nil
		case code := <-results:
			completed++
			if ctx.Err() != nil {
				return "timeout"
			}
			if code == "ok" || code == "certificate" || completed == 2 {
				return code
			}
			if next != nil {
				retry.Reset(300 * time.Millisecond)
			}
		}
	}
}

func probeAddresses(ctx context.Context, dial proxy.ContextDialer, host string, port int, ips []net.IPAddr, offset int) string {
	code := "connect"
	for i := range ips {
		if ctx.Err() != nil {
			return "timeout"
		}
		ip := ips[(i+offset)%len(ips)]
		conn, err := dial.DialContext(ctx, "tcp", net.JoinHostPort(ip.IP.String(), strconv.Itoa(port)))
		if err != nil {
			continue
		}
		tlsConn := tls.Client(conn, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12})
		err = tlsConn.HandshakeContext(ctx)
		conn.Close()
		if err == nil {
			return "ok"
		}
		var certErr *tls.CertificateVerificationError
		if errors.As(err, &certErr) {
			return "certificate"
		}
		code = "tls"
	}
	return code
}
