package mirage

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"syscall"
	"time"
)

const maxPoolReplayBytes = 4096

// pooledConn wraps a pooled *Conn with a transparent immediate-EOF/reset
// redial-and-replay guard covering the first write (<= 4096 B).
type pooledConn struct {
	client *Client
	target TargetAddr

	mu          sync.Mutex
	inner       *Conn
	buf         []byte
	wrote       bool
	active      bool
	replayed    bool
	closedWrite bool
	closed      bool
	inFlight    chan struct{}
	dlRead      time.Time
	dlWrite     time.Time
	cancel      context.CancelFunc
	replayCtx   context.Context
}

func newPooledConn(inner *Conn, client *Client, target TargetAddr) *Conn {
	baseCtx := context.Background()
	if client != nil && client.poolCtx != nil {
		baseCtx = client.poolCtx
	}
	rCtx, cancel := context.WithCancel(baseCtx)
	pc := &pooledConn{
		client:    client,
		target:    target,
		inner:     inner,
		active:    true,
		cancel:    cancel,
		replayCtx: rCtx,
	}
	return &Conn{
		pooled:      pc,
		mode:        inner.mode,
		cipherSuite: inner.cipherSuite,
	}
}

func isReplayablePoolErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, os.ErrDeadlineExceeded) ||
		errors.Is(err, context.Canceled) ||
		errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, net.ErrClosed) {
		return false
	}
	if ne, ok := err.(net.Error); ok && ne.Timeout() {
		return false
	}
	return errors.Is(err, io.EOF) ||
		errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, syscall.EPIPE) ||
		errors.Is(err, syscall.ECONNABORTED)
}

func (p *pooledConn) currentInner() (*Conn, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.inner, p.closed
}

func (p *pooledConn) waitReplay() {
	for {
		p.mu.Lock()
		ch := p.inFlight
		p.mu.Unlock()
		if ch == nil {
			return
		}
		<-ch
	}
}

func (p *pooledConn) disarmLocked() {
	p.active = false
	if len(p.buf) > 0 {
		clear(p.buf)
		p.buf = nil
	}
}

// attemptReplay redials a fresh flagTCPStream to target and replays the captured
// first write (and optional CloseWrite). Returns (true, nil) if this caller
// swapped in a new connection (or waited for another caller that did).
func (p *pooledConn) attemptReplay(failed *Conn, opDeadline time.Time) (bool, error) {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return false, net.ErrClosed
	}
	if ch := p.inFlight; ch != nil {
		p.mu.Unlock()
		<-ch
		p.mu.Lock()
		ok := p.replayed && !p.closed
		closed := p.closed
		p.mu.Unlock()
		if closed {
			return false, net.ErrClosed
		}
		return ok, nil
	}
	if !p.active || p.replayed || p.inner != failed {
		replayed := p.replayed && p.inner != failed && !p.closed
		p.mu.Unlock()
		return replayed, nil
	}
	ch := make(chan struct{})
	p.inFlight = ch
	p.active = false
	replayData := append([]byte(nil), p.buf...)
	clear(p.buf)
	p.buf = nil
	old := p.inner
	dlRead := p.dlRead
	dlWrite := p.dlWrite
	p.mu.Unlock()

	defer func() {
		clear(replayData)
		p.mu.Lock()
		p.inFlight = nil
		close(ch)
		p.mu.Unlock()
	}()

	_ = old.Close()

	dialCtx, cancel := context.WithTimeout(p.replayCtx, 10*time.Second)
	if !opDeadline.IsZero() {
		cancel()
		dialCtx, cancel = context.WithDeadline(p.replayCtx, opDeadline)
	}
	newConn, err := p.client.openStream(dialCtx, flagTCPStream, p.target)
	cancel()
	if err != nil {
		p.mu.Lock()
		closed := p.closed
		p.mu.Unlock()
		if closed {
			return false, net.ErrClosed
		}
		return false, err
	}

	if !dlRead.IsZero() {
		_ = newConn.SetReadDeadline(dlRead)
	}
	if !dlWrite.IsZero() {
		_ = newConn.SetWriteDeadline(dlWrite)
	}

	if len(replayData) > 0 {
		if _, err := newConn.Write(replayData); err != nil {
			_ = newConn.Close()
			return false, err
		}
	}

	// Check closedWrite and closed before publishing newConn.
	p.mu.Lock()
	needCloseWrite := p.closedWrite
	closed := p.closed
	p.mu.Unlock()
	if closed {
		_ = newConn.Close()
		return false, net.ErrClosed
	}
	if needCloseWrite {
		if err := newConn.CloseWrite(); err != nil {
			_ = newConn.Close()
			return false, err
		}
	}

	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		_ = newConn.Close()
		return false, net.ErrClosed
	}
	// Re-apply latest deadlines in case callers updated them while dialing.
	curRead, curWrite := p.dlRead, p.dlWrite
	p.inner = newConn
	p.replayed = true
	p.mu.Unlock()

	if !curRead.Equal(dlRead) {
		_ = newConn.SetReadDeadline(curRead)
	}
	if !curWrite.Equal(dlWrite) {
		_ = newConn.SetWriteDeadline(curWrite)
	}
	return true, nil
}

func (p *pooledConn) Write(b []byte) (int, error) {
	p.waitReplay()
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return 0, net.ErrClosed
	}
	inner := p.inner
	dlWrite := p.dlWrite
	canReplay := false
	if p.active {
		if !p.wrote && len(b) <= maxPoolReplayBytes {
			p.buf = append(p.buf[:0], b...)
			p.wrote = true
			canReplay = true
		} else {
			p.disarmLocked()
		}
	}
	p.mu.Unlock()

	n, err := inner.Write(b)
	if err == nil {
		return n, nil
	}
	if !canReplay || !isReplayablePoolErr(err) {
		p.mu.Lock()
		p.disarmLocked()
		p.mu.Unlock()
		return n, err
	}
	ok, rerr := p.attemptReplay(inner, dlWrite)
	if ok {
		return len(b), nil
	}
	if rerr != nil {
		return n, rerr
	}
	return n, err
}

func (p *pooledConn) Read(b []byte) (int, error) {
	for {
		p.waitReplay()
		p.mu.Lock()
		if p.closed {
			p.mu.Unlock()
			return 0, net.ErrClosed
		}
		inner := p.inner
		active := p.active
		dlRead := p.dlRead
		p.mu.Unlock()

		n, err := inner.Read(b)
		if n > 0 {
			if active {
				p.mu.Lock()
				p.disarmLocked()
				p.mu.Unlock()
			}
			return n, err
		}
		if err == nil {
			return 0, nil
		}
		if active && (isReplayablePoolErr(err) || errors.Is(err, net.ErrClosed)) {
			p.mu.Lock()
			closed := p.closed
			hasReplay := p.inFlight != nil || (p.active && !p.replayed)
			p.mu.Unlock()
			if closed {
				return 0, net.ErrClosed
			}
			if hasReplay {
				ok, rerr := p.attemptReplay(inner, dlRead)
				if ok {
					continue
				}
				if rerr != nil {
					return 0, rerr
				}
			}
		}
		return 0, err
	}
}

func (p *pooledConn) CloseWrite() error {
	p.waitReplay()
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return net.ErrClosed
	}
	p.closedWrite = true
	inner := p.inner
	active := p.active && p.wrote
	dlWrite := p.dlWrite
	p.mu.Unlock()

	err := inner.CloseWrite()
	if err == nil {
		return nil
	}
	if active && isReplayablePoolErr(err) {
		ok, rerr := p.attemptReplay(inner, dlWrite)
		if ok {
			return nil
		}
		if rerr != nil {
			return rerr
		}
	}
	return err
}

func (p *pooledConn) Close() error {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil
	}
	p.closed = true
	p.disarmLocked()
	inner := p.inner
	cancel := p.cancel
	p.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	return inner.Close()
}

func (p *pooledConn) LocalAddr() net.Addr {
	inner, _ := p.currentInner()
	return inner.LocalAddr()
}

func (p *pooledConn) RemoteAddr() net.Addr {
	inner, _ := p.currentInner()
	return inner.RemoteAddr()
}

func (p *pooledConn) SetDeadline(t time.Time) error {
	p.mu.Lock()
	p.dlRead = t
	p.dlWrite = t
	inner := p.inner
	p.mu.Unlock()
	return inner.SetDeadline(t)
}

func (p *pooledConn) SetReadDeadline(t time.Time) error {
	p.mu.Lock()
	p.dlRead = t
	inner := p.inner
	p.mu.Unlock()
	return inner.SetReadDeadline(t)
}

func (p *pooledConn) SetWriteDeadline(t time.Time) error {
	p.mu.Lock()
	p.dlWrite = t
	inner := p.inner
	p.mu.Unlock()
	return inner.SetWriteDeadline(t)
}
