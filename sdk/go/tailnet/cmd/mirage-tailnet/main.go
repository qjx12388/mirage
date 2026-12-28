package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/mirage-protocol/mirage-go/tailnet"
)

func main() {
	sockPath := flag.String("socket", "", "Unix domain socket path for IPC (mode 0600)")
	tcpMode := flag.Bool("tcp", false, "Bind an ephemeral 127.0.0.1 TCP port for IPC")
	flag.Parse()

	token := os.Getenv("MIRAGE_TAILNET_TOKEN")
	if token == "" {
		fmt.Fprintln(os.Stderr, "mirage-tailnet: MIRAGE_TAILNET_TOKEN must be set")
		os.Exit(2)
	}
	if *sockPath == "" && !*tcpMode {
		fmt.Fprintln(os.Stderr, "mirage-tailnet: specify --socket <path> or --tcp")
		os.Exit(2)
	}

	var ln net.Listener
	var err error
	if *sockPath != "" {
		dir := filepath.Dir(*sockPath)
		if err = os.MkdirAll(dir, 0o700); err != nil {
			fmt.Fprintf(os.Stderr, "mirage-tailnet: mkdir %s: %v\n", dir, err)
			os.Exit(1)
		}
		_ = os.Remove(*sockPath)
		ln, err = net.Listen("unix", *sockPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "mirage-tailnet: listen unix %s: %v\n", *sockPath, err)
			os.Exit(1)
		}
		_ = os.Chmod(*sockPath, 0o600)
		defer os.Remove(*sockPath)
	} else {
		ln, err = net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			fmt.Fprintf(os.Stderr, "mirage-tailnet: listen tcp: %v\n", err)
			os.Exit(1)
		}
	}

	stop := make(chan struct{}, 1)
	ipc, err := tailnet.NewIPCServer(token, nil, func() {
		select {
		case stop <- struct{}{}:
		default:
		}
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "mirage-tailnet: %v\n", err)
		os.Exit(1)
	}

	// Signal readiness on stdout as a single JSON line.
	addrInfo := map[string]string{"listen": ln.Addr().String(), "network": ln.Addr().Network()}
	_ = json.NewEncoder(os.Stdout).Encode(addrInfo)

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)

	go func() {
		_ = ipc.Serve(ln)
		select {
		case stop <- struct{}{}:
		default:
		}
	}()

	select {
	case <-sigCh:
	case <-stop:
	}
	_ = ipc.Close()
}
