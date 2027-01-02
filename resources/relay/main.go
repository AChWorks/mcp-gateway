// Gateway's private local Relay engine. No public control API or saved
// plaintext manifest. Rebuild desired state from the installed app on boot.
package main

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"syscall"
	"time"
)

func main() {
	if len(os.Args) != 2 || os.Geteuid() == 0 {
		os.Exit(2)
	}
	syscall.Umask(0077)
	const socket = "storage/framework/relay.sock"
	lock, err := os.OpenFile(socket+".lock", os.O_CREATE|os.O_RDWR, 0600)
	if err != nil || syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		os.Exit(3)
	}
	defer lock.Close()
	if info, err := os.Lstat(socket); err == nil && info.Mode()&os.ModeSocket != 0 {
		os.Remove(socket)
	}
	listener, err := net.Listen("unix", socket)
	if err != nil {
		os.Exit(4)
	}
	defer listener.Close()
	e := engine{live: map[string]*running{}}
	go func() {
		delay := 5 * time.Second
		for {
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			// The CLI sends the snapshot directly over the private socket. Neither
			// the process arguments nor stdout/stderr contain configuration text.
			err := exec.CommandContext(ctx, os.Args[1], "artisan", "gateway:relay-sync", "--no-interaction").Run()
			cancel()
			if err != nil {
				os.Stderr.WriteString("Relay reconciliation failed. Check gateway:relay-sync.\n")
				time.Sleep(delay)
				delay = min(2*delay, time.Minute)
				continue
			}
			delay = 5 * time.Second
			time.Sleep(time.Minute)
		}
	}()
	for {
		c, err := listener.Accept()
		if err != nil {
			os.Exit(5)
		}
		go serve(&e, c)
	}
}

func serve(e *engine, c net.Conn) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(time.Minute))
	var q request
	if json.NewDecoder(c).Decode(&q) != nil {
		return
	}
	json.NewEncoder(c).Encode(e.handle(q))
}
