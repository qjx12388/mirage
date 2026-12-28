package main

/*
#include <stdint.h>
#include <stdlib.h>
#include <sys/types.h>

typedef int (*mirage_protect_fd_cb)(int fd, void *user_data);

static int mirage_call_protect_cb(mirage_protect_fd_cb cb, int fd, void *ud) {
    return cb ? cb(fd, ud) : 0;
}
*/
import "C"

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/mirage-protocol/mirage-go/tailnet"
)

var (
	nextHandle atomic.Int64

	nodesMu sync.RWMutex
	nodes   = make(map[int64]*tailnet.Node)

	connsMu sync.RWMutex
	conns   = make(map[int64]net.Conn)
)

func setErr(errOut **C.char, err error) {
	if errOut == nil || err == nil {
		return
	}
	*errOut = C.CString(err.Error())
}

func getNode(handle int64) (*tailnet.Node, error) {
	if handle <= 0 {
		return nil, errors.New("tailnet cabi: invalid node handle")
	}
	nodesMu.RLock()
	n := nodes[handle]
	nodesMu.RUnlock()
	if n == nil {
		return nil, errors.New("tailnet cabi: unknown or closed node handle")
	}
	return n, nil
}

func getConn(handle int64) (net.Conn, error) {
	if handle <= 0 {
		return nil, errors.New("tailnet cabi: invalid stream handle")
	}
	connsMu.RLock()
	c := conns[handle]
	connsMu.RUnlock()
	if c == nil {
		return nil, errors.New("tailnet cabi: unknown or closed stream handle")
	}
	return c, nil
}

func timeoutCtx(timeoutMS uint32, fallback time.Duration) (context.Context, context.CancelFunc) {
	d := fallback
	if timeoutMS > 0 {
		d = time.Duration(timeoutMS) * time.Millisecond
	}
	return context.WithTimeout(context.Background(), d)
}

//export mirage_tailscale_start
func mirage_tailscale_start(configJSON *C.char, protectCB C.mirage_protect_fd_cb, userData unsafe.Pointer, errOut **C.char) C.int64_t {
	if configJSON == nil {
		setErr(errOut, errors.New("tailnet cabi: config_json is NULL"))
		return 0
	}
	var cfg tailnet.Config
	if err := json.Unmarshal([]byte(C.GoString(configJSON)), &cfg); err != nil {
		setErr(errOut, fmt.Errorf("tailnet cabi: invalid config_json: %w", err))
		return 0
	}
	if protectCB != nil {
		cb := protectCB
		ud := userData
		cfg.ProtectFD = func(fd uintptr) error {
			rc := int(C.mirage_call_protect_cb(cb, C.int(fd), ud))
			if rc != 0 {
				return fmt.Errorf("tailnet cabi: protect_fd callback failed (rc=%d)", rc)
			}
			return nil
		}
	}

	node, err := tailnet.New(cfg)
	if err != nil {
		setErr(errOut, err)
		return 0
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := node.Start(ctx); err != nil {
		setErr(errOut, err)
		return 0
	}
	id := nextHandle.Add(1)
	nodesMu.Lock()
	nodes[id] = node
	nodesMu.Unlock()
	return C.int64_t(id)
}

//export mirage_tailscale_status_json
func mirage_tailscale_status_json(handle C.int64_t, errOut **C.char) *C.char {
	node, err := getNode(int64(handle))
	if err != nil {
		setErr(errOut, err)
		return nil
	}
	b, err := json.Marshal(node.Status())
	if err != nil {
		setErr(errOut, err)
		return nil
	}
	return C.CString(string(b))
}

//export mirage_tailscale_dial_tcp
func mirage_tailscale_dial_tcp(handle C.int64_t, addr *C.char, timeoutMS C.uint32_t, errOut **C.char) C.int64_t {
	node, err := getNode(int64(handle))
	if err != nil {
		setErr(errOut, err)
		return 0
	}
	if addr == nil {
		setErr(errOut, errors.New("tailnet cabi: addr is NULL"))
		return 0
	}
	ctx, cancel := timeoutCtx(uint32(timeoutMS), 15*time.Second)
	defer cancel()
	c, err := node.DialContext(ctx, "tcp", C.GoString(addr))
	if err != nil {
		setErr(errOut, err)
		return 0
	}
	id := nextHandle.Add(1)
	connsMu.Lock()
	conns[id] = c
	connsMu.Unlock()
	return C.int64_t(id)
}

//export mirage_tailscale_stream_write
func mirage_tailscale_stream_write(streamHandle C.int64_t, data *C.uint8_t, length C.size_t, errOut **C.char) C.ssize_t {
	c, err := getConn(int64(streamHandle))
	if err != nil {
		setErr(errOut, err)
		return -1
	}
	if length == 0 {
		return 0
	}
	if data == nil {
		setErr(errOut, errors.New("tailnet cabi: data is NULL"))
		return -1
	}
	src := unsafe.Slice((*byte)(unsafe.Pointer(data)), int(length))
	n, err := c.Write(src)
	if err != nil {
		setErr(errOut, err)
		return -1
	}
	return C.ssize_t(n)
}

//export mirage_tailscale_stream_read
func mirage_tailscale_stream_read(streamHandle C.int64_t, buf *C.uint8_t, capLen C.size_t, timeoutMS C.uint32_t, errOut **C.char) C.ssize_t {
	c, err := getConn(int64(streamHandle))
	if err != nil {
		setErr(errOut, err)
		return -1
	}
	if capLen == 0 {
		return 0
	}
	if buf == nil {
		setErr(errOut, errors.New("tailnet cabi: buf is NULL"))
		return -1
	}
	if timeoutMS > 0 {
		_ = c.SetReadDeadline(time.Now().Add(time.Duration(timeoutMS) * time.Millisecond))
	} else {
		_ = c.SetReadDeadline(time.Time{})
	}
	dst := unsafe.Slice((*byte)(unsafe.Pointer(buf)), int(capLen))
	n, err := c.Read(dst)
	if n > 0 {
		return C.ssize_t(n)
	}
	if err != nil {
		if errors.Is(err, io.EOF) {
			return 0
		}
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			return 0
		}
		setErr(errOut, err)
		return -1
	}
	return 0
}

//export mirage_tailscale_stream_close
func mirage_tailscale_stream_close(streamHandle C.int64_t) {
	if streamHandle <= 0 {
		return
	}
	connsMu.Lock()
	c := conns[int64(streamHandle)]
	delete(conns, int64(streamHandle))
	connsMu.Unlock()
	if c != nil {
		_ = c.Close()
	}
}

//export mirage_tailscale_udp_exchange
func mirage_tailscale_udp_exchange(
	handle C.int64_t,
	target *C.char,
	req *C.uint8_t,
	reqLen C.size_t,
	respBuf *C.uint8_t,
	respCap C.size_t,
	timeoutMS C.uint32_t,
	errOut **C.char,
) C.ssize_t {
	node, err := getNode(int64(handle))
	if err != nil {
		setErr(errOut, err)
		return -1
	}
	if target == nil || respBuf == nil || respCap == 0 {
		setErr(errOut, errors.New("tailnet cabi: invalid udp_exchange arguments"))
		return -1
	}
	if reqLen > 0 && req == nil {
		setErr(errOut, errors.New("tailnet cabi: req is NULL"))
		return -1
	}
	ctx, cancel := timeoutCtx(uint32(timeoutMS), 5*time.Second)
	defer cancel()
	c, err := node.DialContext(ctx, "udp", C.GoString(target))
	if err != nil {
		setErr(errOut, err)
		return -1
	}
	defer c.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(dl)
	}
	var payload []byte
	if reqLen > 0 {
		payload = unsafe.Slice((*byte)(unsafe.Pointer(req)), int(reqLen))
	}
	if _, err := c.Write(payload); err != nil {
		setErr(errOut, err)
		return -1
	}
	dst := unsafe.Slice((*byte)(unsafe.Pointer(respBuf)), int(respCap))
	n, err := c.Read(dst)
	if n > 0 {
		return C.ssize_t(n)
	}
	if err != nil {
		setErr(errOut, err)
		return -1
	}
	return 0
}

//export mirage_tailscale_dns_query
func mirage_tailscale_dns_query(
	handle C.int64_t,
	query *C.uint8_t,
	queryLen C.size_t,
	respBuf *C.uint8_t,
	respCap C.size_t,
	timeoutMS C.uint32_t,
	errOut **C.char,
) C.ssize_t {
	node, err := getNode(int64(handle))
	if err != nil {
		setErr(errOut, err)
		return -1
	}
	if query == nil || queryLen == 0 || respBuf == nil || respCap == 0 {
		setErr(errOut, errors.New("tailnet cabi: invalid dns_query arguments"))
		return -1
	}
	ctx, cancel := timeoutCtx(uint32(timeoutMS), 5*time.Second)
	defer cancel()
	qBytes := unsafe.Slice((*byte)(unsafe.Pointer(query)), int(queryLen))
	ans, err := node.QueryDNS(ctx, qBytes)
	if err != nil {
		setErr(errOut, err)
		return -1
	}
	if len(ans) > int(respCap) {
		setErr(errOut, fmt.Errorf("tailnet cabi: DNS response (%d B) exceeds buffer (%d B)", len(ans), int(respCap)))
		return -1
	}
	dst := unsafe.Slice((*byte)(unsafe.Pointer(respBuf)), int(respCap))
	copy(dst, ans)
	return C.ssize_t(len(ans))
}

//export mirage_tailscale_set_exit_node
func mirage_tailscale_set_exit_node(handle C.int64_t, exitNode *C.char, allowLAN C.int, errOut **C.char) C.int {
	node, err := getNode(int64(handle))
	if err != nil {
		setErr(errOut, err)
		return -1
	}
	target := ""
	if exitNode != nil {
		target = C.GoString(exitNode)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := node.SetExitNode(ctx, target, allowLAN != 0); err != nil {
		setErr(errOut, err)
		return -1
	}
	return 0
}

//export mirage_tailscale_stop
func mirage_tailscale_stop(handle C.int64_t) {
	if handle <= 0 {
		return
	}
	nodesMu.Lock()
	n := nodes[int64(handle)]
	delete(nodes, int64(handle))
	nodesMu.Unlock()
	if n != nil {
		_ = n.Close()
	}
}

//export mirage_tailscale_string_free
func mirage_tailscale_string_free(s *C.char) {
	if s != nil {
		C.free(unsafe.Pointer(s))
	}
}

func main() {}
