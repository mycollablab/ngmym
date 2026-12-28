package ingest

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"

	"github.com/valyala/fastjson"

	"github.com/mycollablab/ngmym/internal/analytics"
)

type Options struct {
	SocketPath   string
	SocketGroup  string // optional; group given write access to the socket
	RcvBuf       int
	RawBuffer    int
	RowBuffer    int
	ParseWorkers int
	// Enrich, when set, is called once per parse worker and returns the
	// function that worker runs on every parsed row (package enrich).
	Enrich func() func(*analytics.Row)
	// Observe, when set, sees every parsed row before it is enriched (with
	// the full client address) and must not block (package bots).
	Observe func(*analytics.Row)
	// Key, when set, must open every line ({"k":"<key>",...}): the socket is
	// open to nginx's worker group, and only nginx knows the key. Lines
	// without it are dropped (they could forge traffic, or get an address
	// banned).
	Key string
}

// Stats are cumulative counters, safe to read from any goroutine.
type Stats struct {
	Received     uint64 `json:"datagrams_received"`
	DroppedRecv  uint64 `json:"dropped_recv"`  // parse queue full
	DroppedParse uint64 `json:"dropped_parse"` // writer queue full
	ParseErrors  uint64 `json:"parse_errors"`
	Forged       uint64 `json:"forged"`    // lines without nginx's key
	Truncated    uint64 `json:"truncated"` // lines cut off and not recoverable
	Salvaged     uint64 `json:"salvaged"`  // lines that arrived cut off and were recovered with one long field shortened
	RcvBufBytes  int    `json:"rcvbuf_bytes"`
	RawQueueLen  int    `json:"raw_queue_len"`
	RowQueueLen  int    `json:"row_queue_len"`
	RowQueueCap  int    `json:"row_queue_cap"`
}

// Pipeline is socket reader -> parse workers -> rows channel. Nothing in it
// ever blocks on a slow consumer: a full queue drops and counts.
type Pipeline struct {
	opt  Options
	log  *slog.Logger
	conn *net.UnixConn
	raw  chan *[]byte
	rows chan analytics.Row
	pool sync.Pool
	wg   sync.WaitGroup

	rcvbuf                                                                      int
	received, droppedRecv, droppedParse, parseErrs, truncated, salvaged, forged atomic.Uint64
}

// slabSize covers ordinary log lines. Longer ones (long URLs or headers) get a
// one-off buffer.
const slabSize = 2048

// Listen creates the socket. Rows() is ready for a consumer immediately;
// Start begins receiving (start the consumer first).
func Listen(opt Options, log *slog.Logger) (*Pipeline, error) {
	if err := prepareSocketPath(opt.SocketPath); err != nil {
		return nil, err
	}
	conn, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: opt.SocketPath, Net: "unixgram"})
	if err != nil {
		return nil, fmt.Errorf("listen %s: %w", opt.SocketPath, err)
	}
	p := &Pipeline{
		opt: opt, log: log, conn: conn,
		raw:  make(chan *[]byte, opt.RawBuffer),
		rows: make(chan analytics.Row, opt.RowBuffer),
	}
	p.pool.New = func() any { b := make([]byte, 0, slabSize); return &b }
	if err := p.setPermissions(); err != nil {
		p.closeSocket()
		return nil, err
	}
	// SO_RCVBUF is clamped to net.core.rmem_max. SO_RCVBUFFORCE is not, but
	// needs CAP_NET_ADMIN; it is the only way to get a large buffer inside
	// containers (LXC, Docker), where rmem_max cannot be changed.
	if err := conn.SetReadBuffer(opt.RcvBuf); err != nil {
		log.Warn("set SO_RCVBUF failed", "err", err)
	}
	if p.rcvbuf = readBufferSize(conn); p.rcvbuf < opt.RcvBuf {
		if rc, err := conn.SyscallConn(); err == nil {
			rc.Control(func(fd uintptr) {
				syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUFFORCE, opt.RcvBuf)
			})
		}
		p.rcvbuf = readBufferSize(conn)
	}
	if p.rcvbuf < opt.RcvBuf {
		log.Warn("socket receive buffer is smaller than requested, so bursts may drop log lines; "+
			"raise net.core.rmem_max, or give ngmym CAP_NET_ADMIN where that sysctl is unavailable (containers)",
			"requested", opt.RcvBuf, "actual", p.rcvbuf)
	}
	return p, nil
}

// prepareSocketPath refuses to start when another process is serving the
// socket and removes a stale file otherwise.
func prepareSocketPath(path string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	fi, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("%s exists and is not a socket", path)
	}
	if c, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: path, Net: "unixgram"}); err == nil {
		c.Close()
		return fmt.Errorf("%s is in use: another ngmym is running", path)
	}
	return os.Remove(path)
}

func (p *Pipeline) setPermissions() error {
	path := p.opt.SocketPath
	if err := os.Chmod(path, 0o660); err != nil {
		return err
	}
	if p.opt.SocketGroup == "" {
		return nil
	}
	gid, err := lookupGID(p.opt.SocketGroup)
	if err != nil {
		return err
	}
	// nginx workers need write on the socket and search on its directory.
	for _, target := range []string{path, filepath.Dir(path)} {
		if err := os.Chown(target, -1, gid); err != nil {
			return fmt.Errorf("chgrp %s to %s: %w", target, p.opt.SocketGroup, err)
		}
	}
	return nil
}

func lookupGID(name string) (int, error) {
	if gid, err := strconv.Atoi(name); err == nil {
		return gid, nil
	}
	g, err := user.LookupGroup(name)
	if err != nil {
		return 0, fmt.Errorf("socket group: %w", err)
	}
	return strconv.Atoi(g.Gid)
}

func readBufferSize(c *net.UnixConn) (n int) {
	rc, err := c.SyscallConn()
	if err != nil {
		return 0
	}
	rc.Control(func(fd uintptr) {
		n, _ = syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUF)
	})
	return n
}

// Rows is closed after Close once every received datagram has been parsed.
func (p *Pipeline) Rows() <-chan analytics.Row { return p.rows }

// Start launches the parse workers and then the receive loop.
func (p *Pipeline) Start() {
	p.wg.Add(p.opt.ParseWorkers)
	for range p.opt.ParseWorkers {
		go p.parseLoop()
	}
	go func() {
		p.recvLoop()
		close(p.raw)
		p.wg.Wait()
		close(p.rows)
	}()
}

// Close stops receiving and removes the socket. Queued datagrams are still
// parsed; Rows() is closed when that is done.
func (p *Pipeline) Close() { p.closeSocket() }

func (p *Pipeline) closeSocket() {
	p.conn.Close()
	os.Remove(p.opt.SocketPath)
}

// recvLoop only reads and hands off, so the kernel queue drains as fast as
// possible.
func (p *Pipeline) recvLoop() {
	buf := make([]byte, 64<<10)
	for {
		n, _, flags, _, err := p.conn.ReadMsgUnix(buf, nil)
		if err != nil {
			if !errors.Is(err, net.ErrClosed) {
				p.log.Error("access socket read failed", "err", err)
			}
			return
		}
		p.received.Add(1)
		// A datagram larger than the read buffer arrives cut off
		// (MSG_TRUNC). It is still passed on: the parser recovers the
		// fields that are complete.
		_ = flags
		var b *[]byte
		if n <= slabSize {
			b = p.pool.Get().(*[]byte)
			*b = append((*b)[:0], buf[:n]...)
		} else {
			big := append([]byte(nil), buf[:n]...)
			b = &big
		}
		select {
		case p.raw <- b:
		default:
			p.droppedRecv.Add(1)
			p.release(b)
		}
	}
}

func (p *Pipeline) release(b *[]byte) {
	if cap(*b) == slabSize {
		p.pool.Put(b)
	}
}

func (p *Pipeline) parseLoop() {
	defer p.wg.Done()
	var parser fastjson.Parser
	enrich := func(*analytics.Row) {}
	if p.opt.Enrich != nil {
		enrich = p.opt.Enrich()
	}
	var mark []byte
	if p.opt.Key != "" {
		mark = []byte(`{"k":"` + p.opt.Key + `",`)
	}
	for b := range p.raw {
		if mark != nil && !keyed(*b, mark) {
			p.forged.Add(1)
			p.release(b)
			continue
		}
		var row analytics.Row
		salvaged, err := ParseLine(&parser, *b, &row)
		if err != nil {
			if errors.Is(err, errTruncated) {
				p.truncated.Add(1)
			} else if n := p.parseErrs.Add(1); n&(n-1) == 0 { // sample: 1st, 2nd, 4th, 8th, ...
				p.log.Debug("unparseable access log line", "err", err, "line", string(*b), "total", n)
			}
			p.release(b)
			continue
		}
		if salvaged {
			p.salvaged.Add(1)
		}
		p.release(b)
		if p.opt.Observe != nil {
			p.opt.Observe(&row)
		}
		enrich(&row)
		select {
		case p.rows <- row:
		default:
			p.droppedParse.Add(1)
		}
	}
}

func (p *Pipeline) Stats() Stats {
	return Stats{
		Received:     p.received.Load(),
		DroppedRecv:  p.droppedRecv.Load(),
		DroppedParse: p.droppedParse.Load(),
		ParseErrors:  p.parseErrs.Load(),
		Forged:       p.forged.Load(),
		Truncated:    p.truncated.Load(),
		Salvaged:     p.salvaged.Load(),
		RcvBufBytes:  p.rcvbuf,
		RawQueueLen:  len(p.raw),
		RowQueueLen:  len(p.rows),
		RowQueueCap:  cap(p.rows),
	}
}

// keyed reports whether a datagram's JSON starts with nginx's key. The
// syslog header before it is short; the key comes first in the line.
func keyed(datagram, mark []byte) bool {
	i := bytes.IndexByte(datagram, '{')
	return i >= 0 && i < 256 && bytes.HasPrefix(datagram[i:], mark)
}
