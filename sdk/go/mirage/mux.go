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
	"sync/atomic"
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
	muxOpenCoalesceDelay  = 2 * time.Millisecond
	muxDataQueueCapacity  = 256
	muxPreRotateWindow    = 15 * time.Second
)

var (
	errMuxClosed      = errors.New("mirage: mux pool closed")
	errMuxAtCapacity  = errors.New("mirage: mux pool at stream capacity")
	errMuxStreamReset = fmt.Errorf("mirage: mux stream reset: %w", syscall.ECONNRESET)

	muxChunkPool = sync.Pool{
		New: func() any {
			b := make([]byte, muxMaxDataPayload)
			return &b
		},
	}
)

func putMuxChunk(ptr *[]byte) {
	if ptr != nil {
		muxChunkPool.Put(ptr)
	}
}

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

type muxDataItem struct {
	first     muxOutFrame
	second    muxOutFrame
	hasSecond bool
}

type pooledChunk struct {
	ptr  *[]byte
	data []byte
	off  int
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
		if !s.draining && activeStreams == 0 && now.Sub(s.lastActivity()) >= s.idleTimeout {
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

func (p *muxPool) warmupOne() {
	now := time.Now()
	p.mu.Lock()
	if p.closed || p.dialing > 0 || len(p.sessions) > 0 || now.Before(p.bgNext) {
		p.mu.Unlock()
		return
	}
	p.dialing++
	p.mu.Unlock()
	go p.dialBackground()
}

func (p *muxPool) triggerBgDial() {
	now := time.Now()
	p.mu.Lock()
	_, activeCount, _ := p.pruneLocked(now)
	// Allow one overlap replacement dial even when MaxConns == 1.
	if p.closed || p.dialing > 0 || activeCount > p.cfg.MaxConns || now.Before(p.bgNext) {
		p.mu.Unlock()
		return
	}
	p.dialing++
	p.mu.Unlock()
	go p.dialBackground()
}

func (p *muxPool) startSessionLocked(conn *Conn) *muxSession {
	sess := newMuxSession(p, conn)
	p.sessions = append(p.sessions, sess)
	p.bgBackoff = 0
	p.bgNext = time.Time{}
	p.lastDialErr = nil
	p.notifyDialWaitLocked()
	return sess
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
	sess := p.startSessionLocked(conn)
	p.mu.Unlock()
	sess.startLoops()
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
				sess = p.startSessionLocked(conn)
				p.mu.Unlock()
				sess.startLoops()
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

	ctrlMu     sync.Mutex
	ctrlQ      []muxOutFrame
	ctrlClosed bool
	writeWake  chan struct{}
	dataCh     chan muxDataItem
	writeDone  chan struct{}

	mu             sync.Mutex
	nextStreamID   uint32
	streams        map[uint32]*muxStream
	draining       bool
	preRotated     bool
	closed         bool
	lastActiveUnix atomic.Int64
	done           chan struct{}
}

func newMuxSession(pool *muxPool, conn *Conn) *muxSession {
	maxStreams := pool.cfg.MaxStreams
	if maxStreams <= 0 || maxStreams > muxMaxHardStreams {
		maxStreams = muxMaxHardStreams
	}
	now := time.Now()
	s := &muxSession{
		pool:              pool,
		conn:              conn,
		createdAt:         now,
		maxStreams:        maxStreams,
		maxLifetime:       pool.cfg.MaxLifetime,
		idleTimeout:       pool.cfg.IdleTimeout,
		finDrain:          pool.finDrain,
		keepaliveInterval: pool.keepaliveInterval,
		writeWake:         make(chan struct{}, 1),
		dataCh:            make(chan muxDataItem, muxDataQueueCapacity),
		writeDone:         make(chan struct{}),
		nextStreamID:      1,
		streams:           make(map[uint32]*muxStream),
		done:              make(chan struct{}),
	}
	s.touchActivity(now)
	return s
}

func (s *muxSession) startLoops() {
	go s.writeLoop()
	go s.readLoop()
	go s.keepaliveLoop()
}

func (s *muxSession) touchActivity(now time.Time) {
	s.lastActiveUnix.Store(now.UnixNano())
}

func (s *muxSession) lastActivity() time.Time {
	return time.Unix(0, s.lastActiveUnix.Load())
}

func (s *muxSession) signalWrite() {
	select {
	case s.writeWake <- struct{}{}:
	default:
	}
}

func (s *muxSession) sendCtrl(f muxOutFrame) bool {
	s.ctrlMu.Lock()
	if s.ctrlClosed {
		s.ctrlMu.Unlock()
		putMuxChunk(f.poolBuf)
		return false
	}
	s.ctrlQ = append(s.ctrlQ, f)
	s.ctrlMu.Unlock()
	s.signalWrite()
	return true
}

func (s *muxSession) sendCtrlID(ftype byte, id uint32) bool {
	var f muxOutFrame
	f.ftype = ftype
	f.prefixLen = 4
	binary.BigEndian.PutUint32(f.prefix[:4], id)
	return s.sendCtrl(f)
}

func (s *muxSession) popCtrl() (muxOutFrame, bool) {
	s.ctrlMu.Lock()
	if len(s.ctrlQ) == 0 {
		s.ctrlMu.Unlock()
		return muxOutFrame{}, false
	}
	f := s.ctrlQ[0]
	s.ctrlQ[0] = muxOutFrame{}
	s.ctrlQ = s.ctrlQ[1:]
	if len(s.ctrlQ) == 0 {
		s.ctrlQ = s.ctrlQ[:0]
	}
	s.ctrlMu.Unlock()
	return f, true
}

func (s *muxSession) drainQueuedBuffers() {
	s.ctrlMu.Lock()
	s.ctrlClosed = true
	for i := range s.ctrlQ {
		putMuxChunk(s.ctrlQ[i].poolBuf)
		s.ctrlQ[i] = muxOutFrame{}
	}
	s.ctrlQ = nil
	s.ctrlMu.Unlock()

	for {
		select {
		case item := <-s.dataCh:
			putMuxChunk(item.first.poolBuf)
			if item.hasSecond {
				putMuxChunk(item.second.poolBuf)
			}
		default:
			return
		}
	}
}

func (s *muxSession) writeLoop() {
	defer func() {
		s.drainQueuedBuffers()
		close(s.writeDone)
	}()

	batch := make([]muxOutFrame, 0, 16)
	est := 0
	appendItem := func(item muxDataItem, est *int) {
		batch = append(batch, item.first)
		*est += int(item.first.prefixLen) + len(item.first.payload)
		if item.hasSecond {
			batch = append(batch, item.second)
			*est += int(item.second.prefixLen) + len(item.second.payload)
		}
	}
	flushBatch := func() bool {
		if len(batch) == 0 {
			return true
		}
		err := s.conn.writeMuxFramesBatched(batch)
		for i := range batch {
			putMuxChunk(batch[i].poolBuf)
			batch[i] = muxOutFrame{}
		}
		batch = batch[:0]
		if err != nil {
			s.abort()
			return false
		}
		return true
	}

	drainCtrlBefore := func(item muxDataItem) bool {
		for {
			f, ok := s.popCtrl()
			if !ok {
				break
			}
			if f.ftype == frameClose {
				putMuxChunk(item.first.poolBuf)
				if item.hasSecond {
					putMuxChunk(item.second.poolBuf)
				}
				return true
			}
			batch = append(batch, f)
			est += int(f.prefixLen) + len(f.payload)
		}
		appendItem(item, &est)
		return false
	}

	for {
		batch = batch[:0]
		est = 0
		closeAfter := false

		// Priority: control queue first, then data channel.
		if f, ok := s.popCtrl(); ok {
			if f.ftype == frameClose {
				closeAfter = true
			} else {
				batch = append(batch, f)
				est += int(f.prefixLen) + len(f.payload)
			}
		} else {
			select {
			case <-s.writeWake:
				if f, ok := s.popCtrl(); ok {
					if f.ftype == frameClose {
						closeAfter = true
					} else {
						batch = append(batch, f)
						est += int(f.prefixLen) + len(f.payload)
					}
				} else {
					continue
				}
			case item := <-s.dataCh:
				// Drain pending priority control frames (e.g., timer-flushed MuxOpen) before MuxData.
				closeAfter = drainCtrlBefore(item)
			case <-s.done:
				return
			}
		}

		if !closeAfter {
			for est < bulkBatchBytes {
				if f, ok := s.popCtrl(); ok {
					if f.ftype == frameClose {
						closeAfter = true
						break
					}
					batch = append(batch, f)
					est += int(f.prefixLen) + len(f.payload)
					continue
				}
				select {
				case item := <-s.dataCh:
					closeAfter = drainCtrlBefore(item)
					if closeAfter {
						goto flush
					}
				default:
					goto flush
				}
			}
		}

	flush:
		if !flushBatch() {
			return
		}
		if closeAfter {
			s.ctrlMu.Lock()
			s.ctrlClosed = true
			s.ctrlMu.Unlock()
			_ = s.conn.SetWriteDeadline(time.Now().Add(muxGracefulCloseLimit))
			_ = s.conn.CloseWrite()
			return
		}
	}
}

func (s *muxSession) openStream(ctx context.Context, target TargetAddr) (*muxStream, error) {
	targetBytes, err := target.encode()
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
	ms := newMuxStream(s, id, targetBytes)
	s.streams[id] = ms
	s.touchActivity(now)
	s.mu.Unlock()

	if err := ctx.Err(); err != nil {
		ms.openMu.Lock()
		ms.pendingOpen = nil
		ms.openFlushed.Store(true)
		ms.openMu.Unlock()
		s.removeStream(id)
		return nil, err
	}
	ms.openMu.Lock()
	if !ms.openFlushed.Load() {
		ms.openTimer = time.AfterFunc(muxOpenCoalesceDelay, ms.flushOpenOnly)
	}
	ms.openMu.Unlock()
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
	s.sendCtrl(muxOutFrame{ftype: frameClose})
	select {
	case <-s.writeDone:
	case <-time.After(muxGracefulCloseLimit + 100*time.Millisecond):
	}
	close(s.done)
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

	s.ctrlMu.Lock()
	s.ctrlClosed = true
	s.ctrlMu.Unlock()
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
			age := now.Sub(s.createdAt)
			if !s.draining && age >= s.maxLifetime {
				s.draining = true
			}
			activeStreams := len(s.streams)
			idleExpired := activeStreams == 0 && (s.draining || now.Sub(s.lastActivity()) >= s.idleTimeout)
			sendChaff := activeStreams > 0 && now.Sub(s.lastActivity()) >= s.keepaliveInterval
			doPreRotate := false
			if activeStreams > 0 && !s.draining && !s.preRotated && s.maxLifetime >= 30*time.Second && age >= s.maxLifetime-muxPreRotateWindow {
				s.preRotated = true
				doPreRotate = true
			}
			s.mu.Unlock()

			if doPreRotate && s.pool != nil {
				s.pool.triggerBgDial()
			}
			if idleExpired {
				s.gracefulClose()
				return
			}
			if sendChaff {
				var chaff [16]byte
				payload := make([]byte, len(chaff))
				s.sendCtrl(muxOutFrame{ftype: frameChaff, payload: payload})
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
		s.touchActivity(now)
		switch ftype {
		case frameMuxData:
			if len(payload) < 4 || len(payload)-4 > muxMaxDataPayload {
				s.abort()
				return
			}
			id := binary.BigEndian.Uint32(payload[:4])
			data := payload[4:]
			s.mu.Lock()
			ms := s.streams[id]
			maxIssued := s.nextStreamID
			s.mu.Unlock()
			if ms == nil {
				if id > 0 && id < maxIssued {
					s.sendCtrlID(frameMuxReset, id)
				}
				continue
			}
			if !ms.pushData(data) {
				s.sendCtrlID(frameMuxReset, id)
				s.removeStream(id)
			}

		case frameMuxFin:
			if len(payload) != 4 {
				s.abort()
				return
			}
			id := binary.BigEndian.Uint32(payload[:4])
			s.mu.Lock()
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

	// Lock ordering: openMu -> mu (never acquire openMu while holding mu).
	openFlushed atomic.Bool
	openMu      sync.Mutex
	pendingOpen []byte
	openTimer   *time.Timer

	mu               sync.Mutex
	recvChunks       []pooledChunk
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

func newMuxStream(sess *muxSession, id uint32, targetBytes []byte) *muxStream {
	return &muxStream{
		sess:        sess,
		id:          id,
		pendingOpen: targetBytes,
		recvCredit:  muxInitWindow,
		sendWindow:  muxInitWindow,
		readWake:    make(chan struct{}),
		writeWake:   make(chan struct{}),
	}
}

func (ms *muxStream) makeOpenFrameLocked() muxOutFrame {
	var f muxOutFrame
	f.ftype = frameMuxOpen
	f.prefixLen = 4
	binary.BigEndian.PutUint32(f.prefix[:4], ms.id)
	f.payload = ms.pendingOpen
	ms.pendingOpen = nil
	if ms.openTimer != nil {
		ms.openTimer.Stop()
		ms.openTimer = nil
	}
	return f
}

func (ms *muxStream) flushOpenOnly() {
	ms.openMu.Lock()
	defer ms.openMu.Unlock()
	if ms.openFlushed.Load() {
		return
	}
	ms.mu.Lock()
	skip := ms.localClosed || ms.reset || ms.sessClosed
	ms.mu.Unlock()
	if skip {
		ms.pendingOpen = nil
		ms.openTimer = nil
		ms.openFlushed.Store(true)
		return
	}
	f := ms.makeOpenFrameLocked()
	// Enqueue MuxOpen before publishing openFlushed so concurrent Write/CloseWrite never overtakes it.
	ms.sess.sendCtrl(f)
	ms.openFlushed.Store(true)
}

func (ms *muxStream) freeRecvChunksLocked() {
	for i := range ms.recvChunks {
		putMuxChunk(ms.recvChunks[i].ptr)
		ms.recvChunks[i] = pooledChunk{}
	}
	ms.recvChunks = nil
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
		ms.freeRecvChunksLocked()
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
		ms.freeRecvChunksLocked()
		ms.wakeReadLocked()
		ms.wakeWriteLocked()
		return false
	}
	ms.recvCredit -= int64(len(data))
	ptr := muxChunkPool.Get().(*[]byte)
	buf := (*ptr)[:muxMaxDataPayload]
	n := copy(buf, data)
	ms.recvChunks = append(ms.recvChunks, pooledChunk{ptr: ptr, data: buf[:n]})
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

func (ms *muxStream) cancelPendingOpen() {
	ms.openMu.Lock()
	if !ms.openFlushed.Load() {
		if ms.openTimer != nil {
			ms.openTimer.Stop()
			ms.openTimer = nil
		}
		ms.pendingOpen = nil
		ms.openFlushed.Store(true)
	}
	ms.openMu.Unlock()
}

func (ms *muxStream) onPeerReset() {
	ms.cancelPendingOpen()
	ms.mu.Lock()
	ms.reset = true
	ms.peerClosed = true
	ms.freeRecvChunksLocked()
	if ms.finTimer != nil {
		ms.finTimer.Stop()
		ms.finTimer = nil
	}
	ms.wakeReadLocked()
	ms.wakeWriteLocked()
	ms.mu.Unlock()
}

func (ms *muxStream) onSessionClosed() {
	ms.cancelPendingOpen()
	ms.mu.Lock()
	ms.sessClosed = true
	ms.peerClosed = true
	ms.freeRecvChunksLocked()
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
		if len(ms.recvChunks) > 0 {
			total := 0
			for total < len(p) && len(ms.recvChunks) > 0 {
				c := &ms.recvChunks[0]
				n := copy(p[total:], c.data[c.off:])
				total += n
				c.off += n
				if c.off == len(c.data) {
					putMuxChunk(c.ptr)
					ms.recvChunks[0] = pooledChunk{}
					ms.recvChunks = ms.recvChunks[1:]
				}
			}
			if len(ms.recvChunks) == 0 {
				if cap(ms.recvChunks) > 64 {
					ms.recvChunks = nil
				} else {
					ms.recvChunks = ms.recvChunks[:0]
				}
			}
			var winInc uint32
			ms.consumed += total
			if ms.consumed >= muxWindowUpdateStep && !ms.peerClosed && !ms.reset && !ms.localClosed && !ms.sessClosed {
				winInc = uint32(ms.consumed)
				ms.consumed = 0
				ms.recvCredit += int64(winInc)
			}
			ms.mu.Unlock()
			if winInc > 0 {
				var f muxOutFrame
				f.ftype = frameMuxWindowUpdate
				f.prefixLen = 8
				binary.BigEndian.PutUint32(f.prefix[:4], ms.id)
				binary.BigEndian.PutUint32(f.prefix[4:8], winInc)
				ms.sess.sendCtrl(f)
			}
			return total, nil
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

func (ms *muxStream) enqueueData(item muxDataItem, dl time.Time) error {
	var t *time.Timer
	var timerCh <-chan time.Time
	if !dl.IsZero() {
		d := time.Until(dl)
		if d <= 0 {
			putMuxChunk(item.first.poolBuf)
			if item.hasSecond {
				putMuxChunk(item.second.poolBuf)
			}
			return muxOpError("write", os.ErrDeadlineExceeded)
		}
		t = time.NewTimer(d)
		timerCh = t.C
		defer t.Stop()
	}
	select {
	case ms.sess.dataCh <- item:
		return nil
	case <-timerCh:
		putMuxChunk(item.first.poolBuf)
		if item.hasSecond {
			putMuxChunk(item.second.poolBuf)
		}
		return muxOpError("write", os.ErrDeadlineExceeded)
	case <-ms.sess.done:
		putMuxChunk(item.first.poolBuf)
		if item.hasSecond {
			putMuxChunk(item.second.poolBuf)
		}
		return net.ErrClosed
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

		ptr := muxChunkPool.Get().(*[]byte)
		buf := (*ptr)[:chunk]
		copy(buf, p[offset:offset+chunk])
		var dataFrame muxOutFrame
		dataFrame.ftype = frameMuxData
		dataFrame.prefixLen = 4
		binary.BigEndian.PutUint32(dataFrame.prefix[:4], ms.id)
		dataFrame.payload = buf
		dataFrame.poolBuf = ptr

		var err error
		if !ms.openFlushed.Load() {
			ms.openMu.Lock()
			if !ms.openFlushed.Load() {
				savedOpen := ms.pendingOpen
				if ms.openTimer != nil {
					ms.openTimer.Stop()
					ms.openTimer = nil
				}
				openFrame := ms.makeOpenFrameLocked()
				err = ms.enqueueData(muxDataItem{first: openFrame, second: dataFrame, hasSecond: true}, dl)
				if err != nil {
					// Restore pendingOpen and timer if first write hit deadline before enqueueing.
					ms.mu.Lock()
					stillAlive := !ms.localClosed && !ms.reset && !ms.sessClosed
					ms.mu.Unlock()
					if stillAlive && !errors.Is(err, net.ErrClosed) {
						ms.pendingOpen = savedOpen
						ms.openTimer = time.AfterFunc(muxOpenCoalesceDelay, ms.flushOpenOnly)
					} else {
						ms.openFlushed.Store(true)
					}
					ms.mu.Lock()
					ms.sendWindow += int64(chunk)
					ms.wakeWriteLocked()
					ms.mu.Unlock()
					ms.openMu.Unlock()
					return offset, err
				}
				ms.openFlushed.Store(true)
				ms.openMu.Unlock()
			} else {
				ms.openMu.Unlock()
				err = ms.enqueueData(muxDataItem{first: dataFrame}, dl)
			}
		} else {
			err = ms.enqueueData(muxDataItem{first: dataFrame}, dl)
		}
		if err != nil {
			ms.mu.Lock()
			ms.sendWindow += int64(chunk)
			ms.wakeWriteLocked()
			ms.mu.Unlock()
			return offset, err
		}
		ms.sess.touchActivity(time.Now())
		offset += chunk
	}
	return len(p), nil
}

func (ms *muxStream) CloseWrite() error {
	ms.openMu.Lock()
	ms.mu.Lock()
	if ms.localClosed {
		ms.mu.Unlock()
		ms.openMu.Unlock()
		return net.ErrClosed
	}
	if ms.localClosedWrite {
		ms.mu.Unlock()
		ms.openMu.Unlock()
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
		var finFrame muxOutFrame
		finFrame.ftype = frameMuxFin
		finFrame.prefixLen = 4
		binary.BigEndian.PutUint32(finFrame.prefix[:4], ms.id)
		var item muxDataItem
		if !ms.openFlushed.Load() {
			openFrame := ms.makeOpenFrameLocked()
			item = muxDataItem{first: openFrame, second: finFrame, hasSecond: true}
			ms.openFlushed.Store(true)
		} else {
			item = muxDataItem{first: finFrame}
		}
		ms.openMu.Unlock()
		if err := ms.enqueueData(item, time.Time{}); err != nil && !errors.Is(err, net.ErrClosed) {
			return err
		}
	} else {
		if !ms.openFlushed.Load() {
			if ms.openTimer != nil {
				ms.openTimer.Stop()
				ms.openTimer = nil
			}
			ms.pendingOpen = nil
			ms.openFlushed.Store(true)
		}
		ms.openMu.Unlock()
	}
	if remove {
		ms.sess.removeStream(ms.id)
	}
	return nil
}

func (ms *muxStream) Close() error {
	ms.openMu.Lock()
	ms.mu.Lock()
	if ms.localClosed {
		ms.mu.Unlock()
		ms.openMu.Unlock()
		return nil
	}
	alreadySentFin := ms.localClosedWrite
	ms.localClosed = true
	ms.localClosedWrite = true
	ms.freeRecvChunksLocked()
	if ms.finTimer != nil {
		ms.finTimer.Stop()
		ms.finTimer = nil
	}
	neverOpened := !ms.openFlushed.Load()
	if neverOpened {
		if ms.openTimer != nil {
			ms.openTimer.Stop()
			ms.openTimer = nil
		}
		ms.pendingOpen = nil
		ms.openFlushed.Store(true)
	}
	skipSend := neverOpened || alreadySentFin || ms.reset || ms.sessClosed
	ms.wakeReadLocked()
	ms.wakeWriteLocked()
	ms.mu.Unlock()
	ms.openMu.Unlock()

	if !skipSend {
		var finFrame muxOutFrame
		finFrame.ftype = frameMuxFin
		finFrame.prefixLen = 4
		binary.BigEndian.PutUint32(finFrame.prefix[:4], ms.id)
		select {
		case ms.sess.dataCh <- muxDataItem{first: finFrame}:
		default:
			// Never block Close() or reorder MuxFin ahead of queued MuxData.
			ms.sess.sendCtrlID(frameMuxReset, ms.id)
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
