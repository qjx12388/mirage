package mirage

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"sync"
	"syscall"
	"time"
)

const (
	muxMaxDataPayload     = maxFramePayload - 4 // 16380 bytes
	muxMaxHardStreams     = 128
	muxInitWindow         = 4 * 1024 * 1024 // 4 MiB per stream
	muxWindowUpdateStep   = 1 * 1024 * 1024 // emit MuxWindowUpdate at >= 1 MiB consumed
	muxDefaultFinDrain    = 30 * time.Second
	muxMaxKeepaliveEvery  = 25 * time.Second
	muxMinKeepaliveEvery  = 5 * time.Second
	muxGracefulCloseLimit = 250 * time.Millisecond
)

var (
	errMuxClosed      = errors.New("mirage: mux pool closed")
	errMuxAtCapacity  = errors.New("mirage: mux pool at stream capacity")
	errMuxStreamReset = fmt.Errorf("mirage: mux stream reset: %w", syscall.ECONNRESET)
)

func muxOpError(op string, err error) error {
	return &net.OpError{Op: op, Net: "mirage-mux", Err: err}
}

func encodeMuxStreamID(id uint32) [4]byte {
	var buf [4]byte
	binary.BigEndian.PutUint32(buf[:], id)
	return buf
}

func encodeMuxOpen(id uint32, target TargetAddr) ([]byte, error) {
	ab, err := target.encode()
	if err != nil {
		return nil, err
	}
	out := make([]byte, 4+len(ab))
	binary.BigEndian.PutUint32(out[:4], id)
	copy(out[4:], ab)
	return out, nil
}

func encodeMuxData(id uint32, data []byte) ([]byte, error) {
	if len(data) > muxMaxDataPayload {
		return nil, errors.New("mirage: mux data payload exceeds 16380 bytes")
	}
	out := make([]byte, 4+len(data))
	binary.BigEndian.PutUint32(out[:4], id)
	copy(out[4:], data)
	return out, nil
}

func encodeMuxWindowUpdate(id uint32, inc uint32) [8]byte {
	var out [8]byte
	binary.BigEndian.PutUint32(out[:4], id)
	binary.BigEndian.PutUint32(out[4:8], inc)
	return out
}

type muxPool struct {
	client *Client
	cfg    MuxConfig
	ctx    context.Context
	cancel context.CancelFunc

	// Overridable timings for unit tests.
	finDrain          time.Duration
	keepaliveInterval time.Duration

	mu          sync.Mutex
	sessions    []*muxSession
	rrIdx       int
	dialing     int
	dialWait    chan struct{}
	lastDialErr error
	bgBackoff   time.Duration
	bgNext      time.Time
	closed      bool
}

func newMuxPool(client *Client, cfg MuxConfig) *muxPool {
	ka := cfg.IdleTimeout / 3
	if ka > muxMaxKeepaliveEvery {
		ka = muxMaxKeepaliveEvery
	}
	if ka < muxMinKeepaliveEvery {
		ka = muxMinKeepaliveEvery
	}
	baseCtx := context.Background()
	if client != nil && client.poolCtx != nil {
		baseCtx = client.poolCtx
	}
	ctx, cancel := context.WithCancel(baseCtx)
	return &muxPool{
		client:            client,
		cfg:               cfg,
		ctx:               ctx,
		cancel:            cancel,
		finDrain:          muxDefaultFinDrain,
		keepaliveInterval: ka,
		dialWait:          make(chan struct{}),
	}
}

func (p *muxPool) notifyDialWaitLocked() {
	close(p.dialWait)
	p.dialWait = make(chan struct{})
}

func (p *muxPool) pruneLocked(now time.Time) (toClose []*muxSession, activeCount int, best *muxSession) {
	kept := p.sessions[:0]
	var eligible []*muxSession
	for _, s := range p.sessions {
		s.mu.Lock()
		if !s.draining && now.Sub(s.createdAt) >= s.maxLifetime {
			s.draining = true
		}
		activeStreams := len(s.streams)
		if !s.draining && activeStreams == 0 && now.Sub(s.lastActive) >= s.idleTimeout {
			s.draining = true
		}
		closed := s.closed
		draining := s.draining
		canAccept := !closed && !draining && activeStreams < s.maxStreams && activeStreams < muxMaxHardStreams
		s.mu.Unlock()

		if closed {
			continue
		}
		if draining && activeStreams == 0 {
			toClose = append(toClose, s)
			continue
		}
		kept = append(kept, s)
		if !draining {
			activeCount++
		}
		if canAccept {
			eligible = append(eligible, s)
		}
	}
	p.sessions = kept
	if len(eligible) == 0 {
		return toClose, activeCount, nil
	}

	// Pick least-loaded eligible session, breaking ties round-robin.
	start := p.rrIdx % len(eligible)
	bestCount := math.MaxInt
	for i := 0; i < len(eligible); i++ {
		idx := (start + i) % len(eligible)
		cand := eligible[idx]
		cand.mu.Lock()
		n := len(cand.streams)
		cand.mu.Unlock()
		if n < bestCount {
			bestCount = n
			best = cand
			p.rrIdx = (idx + 1) % len(eligible)
		}
	}
	return toClose, activeCount, best
}

func (p *muxPool) dialBackground() {
	dialCtx, cancel := context.WithTimeout(p.ctx, 10*time.Second)
	conn, err := p.client.openStream(dialCtx, flagMux, TargetAddr{None: true})
	cancel()

	p.mu.Lock()
	p.dialing--
	if err != nil {
		if p.bgBackoff == 0 {
			p.bgBackoff = time.Second
		} else {
			p.bgBackoff *= 2
			if p.bgBackoff > 30*time.Second {
				p.bgBackoff = 30 * time.Second
			}
		}
		p.bgNext = time.Now().Add(p.bgBackoff)
		if len(p.sessions) == 0 {
			p.lastDialErr = err
		}
		p.notifyDialWaitLocked()
		p.mu.Unlock()
		return
	}
	if p.closed {
		p.notifyDialWaitLocked()
		p.mu.Unlock()
		_ = conn.CloseWrite()
		_ = conn.Close()
		return
	}
	sess := newMuxSession(p, conn)
	p.sessions = append(p.sessions, sess)
	p.bgBackoff = 0
	p.bgNext = time.Time{}
	p.lastDialErr = nil
	p.notifyDialWaitLocked()
	p.mu.Unlock()
	go sess.readLoop()
	go sess.keepaliveLoop()
}

func (p *muxPool) openStream(ctx context.Context, target TargetAddr) (*muxStream, error) {
	waited := false
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		now := time.Now()
		p.mu.Lock()
		if p.closed {
			p.mu.Unlock()
			return nil, errMuxClosed
		}
		toClose, activeCount, best := p.pruneLocked(now)
		if waited && activeCount == 0 && p.dialing == 0 && p.lastDialErr != nil {
			err := p.lastDialErr
			p.mu.Unlock()
			closeMuxSessions(toClose)
			return nil, err
		}
		var spawnBG bool
		var needDial bool
		var waitCh chan struct{}
		if best != nil {
			if activeCount+p.dialing < p.cfg.MaxConns && !now.Before(p.bgNext) {
				p.dialing++
				spawnBG = true
			}
		} else {
			needDial = activeCount+p.dialing < p.cfg.MaxConns && !(activeCount == 0 && p.dialing > 0 && p.lastDialErr != nil)
			if needDial {
				p.dialing++
			} else if p.dialing > 0 {
				waitCh = p.dialWait
			} else if p.lastDialErr != nil && activeCount == 0 {
				err := p.lastDialErr
				p.mu.Unlock()
				closeMuxSessions(toClose)
				return nil, err
			} else {
				p.mu.Unlock()
				closeMuxSessions(toClose)
				return nil, errMuxAtCapacity
			}
		}
		p.mu.Unlock()

		closeMuxSessions(toClose)

		if spawnBG {
			go p.dialBackground()
		}

		if waitCh != nil {
			waited = true
			select {
			case <-waitCh:
				continue
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}

		var sess *muxSession
		if needDial {
			conn, err := p.client.openStream(ctx, flagMux, TargetAddr{None: true})
			p.mu.Lock()
			p.dialing--
			if err != nil {
				p.lastDialErr = err
				// If another session is already healthy, fall back to it instead of failing the stream.
				_, _, fallback := p.pruneLocked(time.Now())
				p.notifyDialWaitLocked()
				p.mu.Unlock()
				if fallback != nil && ctx.Err() == nil {
					sess = fallback
				} else {
					return nil, err
				}
			} else if p.closed {
				p.notifyDialWaitLocked()
				p.mu.Unlock()
				_ = conn.CloseWrite()
				_ = conn.Close()
				return nil, errMuxClosed
			} else {
				sess = newMuxSession(p, conn)
				p.sessions = append(p.sessions, sess)
				p.bgBackoff = 0
				p.bgNext = time.Time{}
				p.lastDialErr = nil
				p.notifyDialWaitLocked()
				p.mu.Unlock()
				go sess.readLoop()
				go sess.keepaliveLoop()
			}
		} else {
			sess = best
		}

		ms, err := sess.openStream(ctx, target)
		if err == nil {
			return ms, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if errors.Is(err, errMuxAtCapacity) {
			// Another goroutine filled this session concurrently; retry once against the pool.
			continue
		}
		return nil, err
	}
}

func (p *muxPool) sessionCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	count := 0
	for _, s := range p.sessions {
		s.mu.Lock()
		if !s.closed {
			count++
		}
		s.mu.Unlock()
	}
	return count
}

func (p *muxPool) Close() error {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil
	}
	p.closed = true
	sessions := p.sessions
	p.sessions = nil
	p.notifyDialWaitLocked()
	p.mu.Unlock()
	p.cancel()

	closeMuxSessions(sessions)
	return nil
}

func closeMuxSessions(sessions []*muxSession) {
	for _, s := range sessions {
		s.gracefulClose()
	}
}

type muxSession struct {
	pool              *muxPool
	conn              *Conn
	createdAt         time.Time
	maxStreams        int
	maxLifetime       time.Duration
	idleTimeout       time.Duration
	finDrain          time.Duration
	keepaliveInterval time.Duration

	writeMu sync.Mutex
	wClosed bool

	mu           sync.Mutex
	nextStreamID uint32
	streams      map[uint32]*muxStream
	draining     bool
	closed       bool
	lastActive   time.Time
	done         chan struct{}
}

func newMuxSession(pool *muxPool, conn *Conn) *muxSession {
	maxStreams := pool.cfg.MaxStreams
	if maxStreams <= 0 || maxStreams > muxMaxHardStreams {
		maxStreams = muxMaxHardStreams
	}
	now := time.Now()
	return &muxSession{
		pool:              pool,
		conn:              conn,
		createdAt:         now,
		maxStreams:        maxStreams,
		maxLifetime:       pool.cfg.MaxLifetime,
		idleTimeout:       pool.cfg.IdleTimeout,
		finDrain:          pool.finDrain,
		keepaliveInterval: pool.keepaliveInterval,
		nextStreamID:      1,
		streams:           make(map[uint32]*muxStream),
		lastActive:        now,
		done:              make(chan struct{}),
	}
}

func (s *muxSession) writeMuxFrame(ftype byte, payload []byte, dl time.Time) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if s.wClosed {
		return net.ErrClosed
	}
	if !dl.IsZero() {
		_ = s.conn.SetWriteDeadline(dl)
		defer s.conn.SetWriteDeadline(time.Time{})
	}
	return s.conn.writeFrame(ftype, payload)
}

func (s *muxSession) openStream(ctx context.Context, target TargetAddr) (*muxStream, error) {
	payload, err := encodeMuxOpen(0, target)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	s.mu.Lock()
	if s.closed || s.draining || now.Sub(s.createdAt) >= s.maxLifetime {
		s.draining = true
		s.mu.Unlock()
		return nil, errMuxAtCapacity
	}
	if len(s.streams) >= s.maxStreams || len(s.streams) >= muxMaxHardStreams {
		s.mu.Unlock()
		return nil, errMuxAtCapacity
	}
	id := s.nextStreamID
	if id == 0 || id == math.MaxUint32 {
		s.draining = true
		s.mu.Unlock()
		return nil, errMuxAtCapacity
	}
	s.nextStreamID++
	ms := newMuxStream(s, id)
	s.streams[id] = ms
	s.lastActive = now
	s.mu.Unlock()

	binary.BigEndian.PutUint32(payload[:4], id)
	if err := ctx.Err(); err != nil {
		s.removeStream(id)
		return nil, err
	}
	if err := s.writeMuxFrame(frameMuxOpen, payload, time.Time{}); err != nil {
		s.removeStream(id)
		s.abort()
		return nil, err
	}
	return ms, nil
}

func (s *muxSession) removeStream(id uint32) {
	var shouldClose bool
	s.mu.Lock()
	if ms, ok := s.streams[id]; ok {
		delete(s.streams, id)
		ms.stopFinTimer()
	}
	if s.draining && !s.closed && len(s.streams) == 0 {
		shouldClose = true
	}
	s.mu.Unlock()
	if shouldClose {
		s.gracefulClose()
	}
}

func (s *muxSession) gracefulClose() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.draining = true
	s.closed = true
	streams := make([]*muxStream, 0, len(s.streams))
	for id, ms := range s.streams {
		streams = append(streams, ms)
		delete(s.streams, id)
	}
	s.mu.Unlock()

	for _, ms := range streams {
		ms.onSessionClosed()
	}
	close(s.done)

	s.writeMu.Lock()
	already := s.wClosed
	s.wClosed = true
	if !already {
		_ = s.conn.SetWriteDeadline(time.Now().Add(muxGracefulCloseLimit))
		_ = s.conn.CloseWrite()
	}
	s.writeMu.Unlock()
	_ = s.conn.Close()
}

func (s *muxSession) abort() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.draining = true
	s.closed = true
	streams := make([]*muxStream, 0, len(s.streams))
	for id, ms := range s.streams {
		streams = append(streams, ms)
		delete(s.streams, id)
	}
	s.mu.Unlock()

	for _, ms := range streams {
		ms.onSessionClosed()
	}
	close(s.done)

	s.writeMu.Lock()
	s.wClosed = true
	s.writeMu.Unlock()
	_ = s.conn.Close()
}

func (s *muxSession) keepaliveLoop() {
	ticker := time.NewTicker(s.keepaliveInterval)
	defer ticker.Stop()
	for {
		select {
		case <-s.done:
			return
		case now := <-ticker.C:
			s.mu.Lock()
			if s.closed {
				s.mu.Unlock()
				return
			}
			if !s.draining && now.Sub(s.createdAt) >= s.maxLifetime {
				s.draining = true
			}
			activeStreams := len(s.streams)
			idleExpired := activeStreams == 0 && (s.draining || now.Sub(s.lastActive) >= s.idleTimeout)
			sendChaff := activeStreams > 0 && now.Sub(s.lastActive) >= s.keepaliveInterval
			s.mu.Unlock()

			if idleExpired {
				s.gracefulClose()
				return
			}
			if sendChaff {
				var chaff [16]byte
				if err := s.writeMuxFrame(frameChaff, chaff[:], time.Time{}); err != nil {
					s.abort()
					return
				}
			}
		}
	}
}

func (s *muxSession) readLoop() {
	for {
		ftype, payload, eof, err := s.conn.readFrame()
		if err != nil || eof {
			if eof {
				s.gracefulClose()
			} else {
				s.abort()
			}
			return
		}
		now := time.Now()
		switch ftype {
		case frameMuxData:
			if len(payload) < 4 || len(payload)-4 > muxMaxDataPayload {
				s.abort()
				return
			}
			id := binary.BigEndian.Uint32(payload[:4])
			data := payload[4:]
			s.mu.Lock()
			s.lastActive = now
			ms := s.streams[id]
			maxIssued := s.nextStreamID
			s.mu.Unlock()
			if ms == nil {
				if id > 0 && id < maxIssued {
					rst := encodeMuxStreamID(id)
					_ = s.writeMuxFrame(frameMuxReset, rst[:], time.Time{})
				}
				continue
			}
			if !ms.pushData(data) {
				rst := encodeMuxStreamID(id)
				_ = s.writeMuxFrame(frameMuxReset, rst[:], time.Time{})
				s.removeStream(id)
			}

		case frameMuxFin:
			if len(payload) != 4 {
				s.abort()
				return
			}
			id := binary.BigEndian.Uint32(payload[:4])
			s.mu.Lock()
			s.lastActive = now
			ms := s.streams[id]
			s.mu.Unlock()
			if ms != nil && ms.onPeerFin() {
				s.removeStream(id)
			}

		case frameMuxReset:
			if len(payload) != 4 {
				s.abort()
				return
			}
			id := binary.BigEndian.Uint32(payload[:4])
			s.mu.Lock()
			s.lastActive = now
			ms := s.streams[id]
			s.mu.Unlock()
			if ms != nil {
				ms.onPeerReset()
				s.removeStream(id)
			}

		case frameMuxWindowUpdate:
			if len(payload) != 8 {
				s.abort()
				return
			}
			id := binary.BigEndian.Uint32(payload[:4])
			inc := binary.BigEndian.Uint32(payload[4:8])
			if inc == 0 {
				s.abort()
				return
			}
			s.mu.Lock()
			s.lastActive = now
			ms := s.streams[id]
			s.mu.Unlock()
			if ms != nil {
				ms.addSendWindow(inc)
			}

		default:
			// Ignore unexpected frames on a mux outer connection only if benign; otherwise abort.
			s.abort()
			return
		}
	}
}

type muxStream struct {
	sess *muxSession
	id   uint32

	mu               sync.Mutex
	recvBuf          []byte
	recvOff          int
	recvCredit       int64
	consumed         int
	sendWindow       int64
	peerClosed       bool
	localClosedWrite bool
	localClosed      bool
	reset            bool
	sessClosed       bool
	readDL           time.Time
	writeDL          time.Time
	readWake         chan struct{}
	writeWake        chan struct{}
	finTimer         *time.Timer
}

func newMuxStream(sess *muxSession, id uint32) *muxStream {
	return &muxStream{
		sess:       sess,
		id:         id,
		recvCredit: muxInitWindow,
		sendWindow: muxInitWindow,
		readWake:   make(chan struct{}),
		writeWake:  make(chan struct{}),
	}
}

func (ms *muxStream) wakeReadLocked() {
	close(ms.readWake)
	ms.readWake = make(chan struct{})
}

func (ms *muxStream) wakeWriteLocked() {
	close(ms.writeWake)
	ms.writeWake = make(chan struct{})
}

func (ms *muxStream) stopFinTimer() {
	ms.mu.Lock()
	t := ms.finTimer
	ms.finTimer = nil
	ms.mu.Unlock()
	if t != nil {
		t.Stop()
	}
}

func (ms *muxStream) startOrResetFinTimerLocked() {
	if !ms.localClosedWrite || ms.peerClosed || ms.reset || ms.localClosed || ms.sessClosed {
		return
	}
	if ms.finTimer != nil {
		ms.finTimer.Reset(ms.sess.finDrain)
		return
	}
	ms.finTimer = time.AfterFunc(ms.sess.finDrain, func() {
		ms.mu.Lock()
		if ms.peerClosed || ms.reset || ms.localClosed || ms.sessClosed {
			ms.finTimer = nil
			ms.mu.Unlock()
			return
		}
		ms.finTimer = nil
		ms.peerClosed = true
		ms.wakeReadLocked()
		ms.wakeWriteLocked()
		ms.mu.Unlock()
		ms.sess.removeStream(ms.id)
	})
}

func (ms *muxStream) pushData(data []byte) bool {
	if len(data) == 0 {
		return true
	}
	ms.mu.Lock()
	defer ms.mu.Unlock()
	if ms.localClosed || ms.reset || ms.sessClosed || ms.peerClosed {
		return false
	}
	if int64(len(data)) > ms.recvCredit {
		ms.reset = true
		ms.peerClosed = true
		ms.wakeReadLocked()
		ms.wakeWriteLocked()
		return false
	}
	ms.recvCredit -= int64(len(data))
	ms.recvBuf = append(ms.recvBuf, data...)
	if ms.finTimer != nil {
		ms.finTimer.Reset(ms.sess.finDrain)
	}
	ms.wakeReadLocked()
	return true
}

func (ms *muxStream) onPeerFin() bool {
	ms.mu.Lock()
	ms.peerClosed = true
	if ms.finTimer != nil {
		ms.finTimer.Stop()
		ms.finTimer = nil
	}
	ms.wakeReadLocked()
	remove := ms.localClosedWrite || ms.localClosed || ms.reset
	ms.mu.Unlock()
	return remove
}

func (ms *muxStream) onPeerReset() {
	ms.mu.Lock()
	ms.reset = true
	ms.peerClosed = true
	if ms.finTimer != nil {
		ms.finTimer.Stop()
		ms.finTimer = nil
	}
	ms.wakeReadLocked()
	ms.wakeWriteLocked()
	ms.mu.Unlock()
}

func (ms *muxStream) onSessionClosed() {
	ms.mu.Lock()
	ms.sessClosed = true
	ms.peerClosed = true
	if ms.finTimer != nil {
		ms.finTimer.Stop()
		ms.finTimer = nil
	}
	ms.wakeReadLocked()
	ms.wakeWriteLocked()
	ms.mu.Unlock()
}

func (ms *muxStream) addSendWindow(inc uint32) {
	ms.mu.Lock()
	if math.MaxInt64-ms.sendWindow < int64(inc) {
		ms.sendWindow = math.MaxInt64
	} else {
		ms.sendWindow += int64(inc)
	}
	ms.wakeWriteLocked()
	ms.mu.Unlock()
}

func (ms *muxStream) Read(p []byte) (int, error) {
	for {
		ms.mu.Lock()
		if ms.localClosed {
			ms.mu.Unlock()
			return 0, net.ErrClosed
		}
		avail := len(ms.recvBuf) - ms.recvOff
		if avail > 0 {
			n := copy(p, ms.recvBuf[ms.recvOff:])
			ms.recvOff += n
			if ms.recvOff == len(ms.recvBuf) {
				ms.recvBuf = nil
				ms.recvOff = 0
			} else if ms.recvOff >= 16384 && ms.recvOff*2 >= len(ms.recvBuf) {
				rem := copy(ms.recvBuf, ms.recvBuf[ms.recvOff:])
				ms.recvBuf = ms.recvBuf[:rem]
				ms.recvOff = 0
			}
			var winInc uint32
			ms.consumed += n
			if ms.consumed >= muxWindowUpdateStep && !ms.peerClosed && !ms.reset && !ms.localClosed && !ms.sessClosed {
				winInc = uint32(ms.consumed)
				ms.consumed = 0
				ms.recvCredit += int64(winInc)
			}
			ms.mu.Unlock()
			if winInc > 0 {
				upd := encodeMuxWindowUpdate(ms.id, winInc)
				if err := ms.sess.writeMuxFrame(frameMuxWindowUpdate, upd[:], time.Time{}); err != nil {
					ms.sess.abort()
				}
			}
			return n, nil
		}
		if ms.reset {
			ms.mu.Unlock()
			return 0, errMuxStreamReset
		}
		if ms.peerClosed || ms.sessClosed {
			ms.mu.Unlock()
			return 0, io.EOF
		}
		dl := ms.readDL
		wake := ms.readWake
		ms.mu.Unlock()

		var t *time.Timer
		var timerCh <-chan time.Time
		if !dl.IsZero() {
			d := time.Until(dl)
			if d <= 0 {
				return 0, muxOpError("read", os.ErrDeadlineExceeded)
			}
			t = time.NewTimer(d)
			timerCh = t.C
		}
		select {
		case <-wake:
			if t != nil {
				t.Stop()
			}
		case <-timerCh:
			return 0, muxOpError("read", os.ErrDeadlineExceeded)
		case <-ms.sess.done:
			if t != nil {
				t.Stop()
			}
		}
	}
}

func (ms *muxStream) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	offset := 0
	for offset < len(p) {
		ms.mu.Lock()
		if ms.localClosed || ms.localClosedWrite || ms.sessClosed {
			ms.mu.Unlock()
			return offset, net.ErrClosed
		}
		if ms.reset {
			ms.mu.Unlock()
			return offset, errMuxStreamReset
		}
		dl := ms.writeDL
		if !dl.IsZero() && !time.Now().Before(dl) {
			ms.mu.Unlock()
			return offset, muxOpError("write", os.ErrDeadlineExceeded)
		}
		if ms.sendWindow <= 0 {
			wake := ms.writeWake
			ms.mu.Unlock()

			var t *time.Timer
			var timerCh <-chan time.Time
			if !dl.IsZero() {
				d := time.Until(dl)
				if d <= 0 {
					return offset, muxOpError("write", os.ErrDeadlineExceeded)
				}
				t = time.NewTimer(d)
				timerCh = t.C
			}
			select {
			case <-wake:
				if t != nil {
					t.Stop()
				}
			case <-timerCh:
				return offset, muxOpError("write", os.ErrDeadlineExceeded)
			case <-ms.sess.done:
				if t != nil {
					t.Stop()
				}
			}
			continue
		}

		chunk := len(p) - offset
		if chunk > muxMaxDataPayload {
			chunk = muxMaxDataPayload
		}
		if int64(chunk) > ms.sendWindow {
			chunk = int(ms.sendWindow)
		}
		ms.sendWindow -= int64(chunk)
		ms.mu.Unlock()

		framePayload, err := encodeMuxData(ms.id, p[offset:offset+chunk])
		if err != nil {
			return offset, err
		}
		ms.sess.mu.Lock()
		ms.sess.lastActive = time.Now()
		ms.sess.mu.Unlock()

		if err := ms.sess.writeMuxFrame(frameMuxData, framePayload, time.Time{}); err != nil {
			ms.sess.abort()
			return offset, err
		}
		offset += chunk
	}
	return len(p), nil
}

func (ms *muxStream) CloseWrite() error {
	ms.mu.Lock()
	if ms.localClosed {
		ms.mu.Unlock()
		return net.ErrClosed
	}
	if ms.localClosedWrite {
		ms.mu.Unlock()
		return nil
	}
	ms.localClosedWrite = true
	ms.wakeWriteLocked()
	skipSend := ms.reset || ms.sessClosed
	remove := ms.peerClosed || ms.reset || ms.sessClosed
	if !remove {
		ms.startOrResetFinTimerLocked()
	}
	ms.mu.Unlock()

	if !skipSend {
		fin := encodeMuxStreamID(ms.id)
		if err := ms.sess.writeMuxFrame(frameMuxFin, fin[:], time.Time{}); err != nil {
			ms.sess.abort()
			return err
		}
	}
	if remove {
		ms.sess.removeStream(ms.id)
	}
	return nil
}

func (ms *muxStream) Close() error {
	ms.mu.Lock()
	if ms.localClosed {
		ms.mu.Unlock()
		return nil
	}
	alreadySentFin := ms.localClosedWrite
	ms.localClosed = true
	ms.localClosedWrite = true
	ms.recvBuf = nil
	ms.recvOff = 0
	if ms.finTimer != nil {
		ms.finTimer.Stop()
		ms.finTimer = nil
	}
	skipSend := alreadySentFin || ms.reset || ms.sessClosed
	ms.wakeReadLocked()
	ms.wakeWriteLocked()
	ms.mu.Unlock()

	if !skipSend {
		fin := encodeMuxStreamID(ms.id)
		if err := ms.sess.writeMuxFrame(frameMuxFin, fin[:], time.Time{}); err != nil {
			ms.sess.abort()
		}
	}
	ms.sess.removeStream(ms.id)
	return nil
}

func (ms *muxStream) LocalAddr() net.Addr  { return ms.sess.conn.LocalAddr() }
func (ms *muxStream) RemoteAddr() net.Addr { return ms.sess.conn.RemoteAddr() }

func (ms *muxStream) SetDeadline(t time.Time) error {
	ms.mu.Lock()
	ms.readDL = t
	ms.writeDL = t
	ms.wakeReadLocked()
	ms.wakeWriteLocked()
	ms.mu.Unlock()
	return nil
}

func (ms *muxStream) SetReadDeadline(t time.Time) error {
	ms.mu.Lock()
	ms.readDL = t
	ms.wakeReadLocked()
	ms.mu.Unlock()
	return nil
}

func (ms *muxStream) SetWriteDeadline(t time.Time) error {
	ms.mu.Lock()
	ms.writeDL = t
	ms.wakeWriteLocked()
	ms.mu.Unlock()
	return nil
}
