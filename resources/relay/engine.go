package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net"
	"strconv"
	"sync"
	"time"

	"github.com/xtls/xray-core/core"
	"golang.org/x/net/proxy"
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
	port         int
	pendingUntil time.Time
}
type engine struct {
	mu   sync.Mutex
	live map[string]*running
}

func start(r route, p profile) (instance *core.Instance, err error) {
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
		"inbounds": []object{{"protocol": "socks", "listen": "127.0.0.1", "port": r.Port,
			"settings": object{"auth": "password", "users": []object{{"user": "gateway", "pass": r.Password}}}}},
		"outbounds": []object{p.Outbound},
	})
	return core.StartInstance("json", config)
}

func (e *engine) open(r route, p profile, pending bool) error {
	if _, ok := e.live[r.Generation]; ok {
		return errors.New("duplicate")
	}
	instance, err := start(r, p)
	if err != nil {
		return errors.New("start")
	}
	s := &running{instance: instance, port: r.Port}
	if pending {
		s.pendingUntil = time.Now().Add(2 * time.Minute)
	}
	e.live[r.Generation] = s
	return nil
}

func (e *engine) close(key string) {
	if s := e.live[key]; s != nil {
		delete(e.live, key)
		s.instance.Close()
	}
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
	return ok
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
	case "test":
		e.mu.Lock()
		current := e.live[r.Generation]
		e.mu.Unlock()
		if current == nil || current.port != r.Port {
			return result{Code: "offline"}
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
	code := "connect"
	for _, ip := range ips {
		conn, err := dial.(proxy.ContextDialer).DialContext(ctx, "tcp", net.JoinHostPort(ip.IP.String(), strconv.Itoa(port)))
		if err != nil {
			continue
		}
		tlsConn := tls.Client(conn, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12})
		err = tlsConn.HandshakeContext(ctx)
		conn.Close()
		if err == nil {
			return "ok"
		}
		code = "tls"
	}
	return code
}
