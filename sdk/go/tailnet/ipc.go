package tailnet

import (
	"bufio"
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

// IPCServer serves the authenticated local control and data plane for mirage-tailnet.
type IPCServer struct {
	token   []byte
	factory func(Config) (*Node, error)

	mu   sync.Mutex
	node *Node

	srv    *http.Server
	onStop func()
}

// NewIPCServer constructs an IPCServer authenticated by token (must be non-empty).
// If factory is nil, New is used.
func NewIPCServer(token string, factory func(Config) (*Node, error), onStop func()) (*IPCServer, error) {
	if token == "" {
		return nil, errors.New("tailnet ipc: empty auth token")
	}
	if factory == nil {
		factory = New
	}
	s := &IPCServer{
		token:   []byte(token),
		factory: factory,
		onStop:  onStop,
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/start", s.auth(s.handleStart))
	mux.HandleFunc("GET /v1/status", s.auth(s.handleStatus))
	mux.HandleFunc("POST /v1/exit-node", s.auth(s.handleExitNode))
	mux.HandleFunc("POST /v1/routes", s.auth(s.handleRoutes))
	mux.HandleFunc("POST /v1/dns", s.auth(s.handleDNS))
	mux.HandleFunc("POST /v1/dial", s.auth(s.handleDial))
	mux.HandleFunc("POST /v1/udp", s.auth(s.handleUDP))
	mux.HandleFunc("POST /v1/udp/mux", s.auth(s.handleUDPMux))
	mux.HandleFunc("POST /v1/shutdown", s.auth(s.handleShutdown))

	s.srv = &http.Server{Handler: mux}
	return s, nil
}

// Serve serves IPC requests on ln until closed.
func (s *IPCServer) Serve(ln net.Listener) error {
	err := s.srv.Serve(ln)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// Close closes the HTTP listener and active Tailnet node.
func (s *IPCServer) Close() error {
	_ = s.srv.Close()
	s.mu.Lock()
	node := s.node
	s.node = nil
	s.mu.Unlock()
	if node != nil {
		return node.Close()
	}
	return nil
}

func (s *IPCServer) auth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		got := []byte(r.Header.Get("X-Mirage-Token"))
		if len(got) != len(s.token) || subtle.ConstantTimeCompare(got, s.token) != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next(w, r)
	}
}

func (s *IPCServer) activeNode() *Node {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.node
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		b = []byte(`{"error":"json marshal failed"}`)
		code = http.StatusInternalServerError
	}
	b = append(b, '\n')
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(b)))
	w.WriteHeader(code)
	_, _ = w.Write(b)
}

func (s *IPCServer) handleStart(w http.ResponseWriter, r *http.Request) {
	var cfg Config
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&cfg); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	s.mu.Lock()
	existing := s.node
	s.mu.Unlock()
	if existing != nil {
		writeJSON(w, http.StatusOK, existing.Status())
		return
	}

	node, err := s.factory(cfg)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	startCtx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	if err := node.Start(startCtx); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	s.mu.Lock()
	s.node = node
	s.mu.Unlock()

	waitMS := 5000
	if q := r.URL.Query().Get("wait_ms"); q != "" {
		if parsed, perr := strconv.Atoi(q); perr == nil && parsed >= 0 && parsed <= 60000 {
			waitMS = parsed
		}
	}
	if waitMS > 0 {
		wctx, wcancel := context.WithTimeout(r.Context(), time.Duration(waitMS)*time.Millisecond)
		st, _ := node.WaitReady(wctx)
		wcancel()
		writeJSON(w, http.StatusOK, st)
		return
	}
	writeJSON(w, http.StatusOK, node.Status())
}

func (s *IPCServer) handleStatus(w http.ResponseWriter, _ *http.Request) {
	n := s.activeNode()
	if n == nil {
		writeJSON(w, http.StatusOK, Status{BackendState: "NoState"})
		return
	}
	writeJSON(w, http.StatusOK, n.Status())
}

func (s *IPCServer) handleExitNode(w http.ResponseWriter, r *http.Request) {
	n := s.activeNode()
	if n == nil {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "node not started"})
		return
	}
	var req struct {
		ExitNode string `json:"exit_node"`
		AllowLAN bool   `json:"exit_node_allow_lan_access"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if err := n.SetExitNode(r.Context(), req.ExitNode, req.AllowLAN); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, n.Status())
}

func (s *IPCServer) handleRoutes(w http.ResponseWriter, r *http.Request) {
	n := s.activeNode()
	if n == nil {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "node not started"})
		return
	}
	var req struct {
		AcceptRoutes      bool     `json:"accept_routes"`
		AdvertiseRoutes   []string `json:"advertise_routes"`
		AdvertiseExitNode bool     `json:"advertise_exit_node"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if err := n.SetRoutes(r.Context(), req.AcceptRoutes, req.AdvertiseRoutes, req.AdvertiseExitNode); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, n.Status())
}

func (s *IPCServer) handleDNS(w http.ResponseWriter, r *http.Request) {
	n := s.activeNode()
	if n == nil {
		http.Error(w, "node not started", http.StatusConflict)
		return
	}
	query, err := io.ReadAll(io.LimitReader(r.Body, 65536))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	resp, err := n.QueryDNS(ctx, query)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	w.Header().Set("Content-Type", "application/dns-message")
	w.Header().Set("Content-Length", strconv.Itoa(len(resp)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(resp)
}

func (s *IPCServer) handleDial(w http.ResponseWriter, r *http.Request) {
	n := s.activeNode()
	if n == nil {
		http.Error(w, "node not started", http.StatusConflict)
		return
	}
	network := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("net")))
	if network == "" {
		network = "tcp"
	}
	if network != "tcp" && network != "udp" {
		http.Error(w, "invalid network", http.StatusBadRequest)
		return
	}
	addr := strings.TrimSpace(r.URL.Query().Get("addr"))
	if _, _, err := net.SplitHostPort(addr); err != nil {
		http.Error(w, "invalid addr", http.StatusBadRequest)
		return
	}
	dctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	peerConn, err := n.DialContext(dctx, network, addr)
	cancel()
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer peerConn.Close()

	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijack unsupported", http.StatusInternalServerError)
		return
	}
	clientConn, brw, err := hj.Hijack()
	if err != nil {
		return
	}
	defer clientConn.Close()
	_, _ = clientConn.Write([]byte("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n"))

	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(peerConn, brw)
		if cw, ok := peerConn.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(clientConn, peerConn)
		if cw, ok := clientConn.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		done <- struct{}{}
	}()
	<-done
	<-done
}

func (s *IPCServer) handleUDP(w http.ResponseWriter, r *http.Request) {
	n := s.activeNode()
	if n == nil {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "node not started"})
		return
	}
	var req struct {
		Target     string `json:"target"`
		PayloadB64 string `json:"payload_b64"`
		TimeoutMS  int    `json:"timeout_ms"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if _, _, err := net.SplitHostPort(req.Target); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid target"})
		return
	}
	payload, err := base64.StdEncoding.DecodeString(req.PayloadB64)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid payload_b64"})
		return
	}
	timeout := 5 * time.Second
	if req.TimeoutMS > 0 && req.TimeoutMS <= 30000 {
		timeout = time.Duration(req.TimeoutMS) * time.Millisecond
	}
	ctx, cancel := context.WithTimeout(r.Context(), timeout)
	defer cancel()
	conn, err := n.DialContext(ctx, "udp", req.Target)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	if _, err := conn.Write(payload); err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	buf := make([]byte, 65535)
	nr, err := conn.Read(buf)
	if err != nil {
		writeJSON(w, http.StatusGatewayTimeout, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"payload_b64": base64.StdEncoding.EncodeToString(buf[:nr]),
	})
}

// handleUDPMux upgrades to a persistent bidirectional framed UDP stream:
// each frame is [u16_be addr_len][addr_utf8][u16_be payload_len][payload].
func (s *IPCServer) handleUDPMux(w http.ResponseWriter, r *http.Request) {
	n := s.activeNode()
	if n == nil {
		http.Error(w, "node not started", http.StatusConflict)
		return
	}
	ip4, ip6 := n.server.TailscaleIPs()
	var bindAddr string
	if ip4.IsValid() {
		bindAddr = net.JoinHostPort(ip4.String(), "0")
	} else if ip6.IsValid() {
		bindAddr = net.JoinHostPort(ip6.String(), "0")
	} else {
		http.Error(w, "tailnet IP unavailable", http.StatusServiceUnavailable)
		return
	}
	pc, err := n.ListenPacket("udp", bindAddr)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer pc.Close()

	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijack unsupported", http.StatusInternalServerError)
		return
	}
	cc, brw, err := hj.Hijack()
	if err != nil {
		return
	}
	defer cc.Close()
	_, _ = cc.Write([]byte("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n"))

	var wmu sync.Mutex
	done := make(chan struct{}, 2)

	go func() {
		defer func() { done <- struct{}{} }()
		rd := bufio.NewReader(brw)
		var hdr [2]byte
		for {
			if _, err := io.ReadFull(rd, hdr[:]); err != nil {
				return
			}
			alen := int(binary.BigEndian.Uint16(hdr[:]))
			addrBuf := make([]byte, alen)
			if _, err := io.ReadFull(rd, addrBuf); err != nil {
				return
			}
			if _, err := io.ReadFull(rd, hdr[:]); err != nil {
				return
			}
			plen := int(binary.BigEndian.Uint16(hdr[:]))
			pl := make([]byte, plen)
			if _, err := io.ReadFull(rd, pl); err != nil {
				return
			}
			var ua *net.UDPAddr
			if ap, perr := netip.ParseAddrPort(string(addrBuf)); perr == nil {
				ua = net.UDPAddrFromAddrPort(ap)
			} else {
				var rerr error
				ua, rerr = net.ResolveUDPAddr("udp", string(addrBuf))
				if rerr != nil {
					continue
				}
			}
			_, _ = pc.WriteTo(pl, ua)
		}
	}()

	go func() {
		defer func() { done <- struct{}{} }()
		buf := make([]byte, 65535)
		for {
			nr, src, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			ab := []byte(src.String())
			if len(ab) > 0xffff || nr > 0xffff {
				continue
			}
			frame := make([]byte, 4+len(ab)+nr)
			binary.BigEndian.PutUint16(frame[0:2], uint16(len(ab)))
			copy(frame[2:2+len(ab)], ab)
			binary.BigEndian.PutUint16(frame[2+len(ab):4+len(ab)], uint16(nr))
			copy(frame[4+len(ab):], buf[:nr])
			wmu.Lock()
			_, werr := cc.Write(frame)
			wmu.Unlock()
			if werr != nil {
				return
			}
		}
	}()

	<-done
}

func (s *IPCServer) handleShutdown(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "shutting_down"})
	if fl, ok := w.(http.Flusher); ok {
		fl.Flush()
	}
	go func() {
		time.Sleep(50 * time.Millisecond)
		_ = s.Close()
		if s.onStop != nil {
			s.onStop()
		}
	}()
}

// Unused helper guard if callers want formatted errors cleanly.
var _ = fmt.Sprintf
