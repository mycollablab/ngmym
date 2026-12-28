package ingest

import (
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

func testOptions(t *testing.T) Options {
	// Unix socket paths are limited to ~108 bytes; t.TempDir can exceed that.
	dir, err := os.MkdirTemp("", "ngmym")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return Options{SocketPath: filepath.Join(dir, "run", "access.sock"), RcvBuf: 1 << 20, RawBuffer: 1024, RowBuffer: 1024, ParseWorkers: 2}
}

func TestPipelineEndToEnd(t *testing.T) {
	opt := testOptions(t)
	p, err := Listen(opt, quiet)
	if err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(opt.SocketPath)
	if err != nil || fi.Mode().Perm() != 0o660 {
		t.Fatalf("socket mode: %v %v", fi.Mode(), err)
	}
	// A second instance must refuse to take over a live socket.
	if _, err := Listen(opt, quiet); err == nil {
		t.Fatal("second Listen on a live socket should fail")
	}
	p.Start()

	c, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: opt.SocketPath, Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	const good = 200
	for range good {
		if _, err := c.Write([]byte(sample)); err != nil {
			t.Fatal(err)
		}
	}
	c.Write([]byte("<190>Nov 30 12:00:00 ngmym: not json at all"))
	c.Write([]byte(`<190>Nov 30 12:00:00 ngmym: {"t":1796040000.1,"s":200,"u":"/cut-by-ngin`))

	deadline := time.Now().Add(5 * time.Second)
	for p.Stats().Received < good+2 {
		if time.Now().After(deadline) {
			t.Fatalf("received %d datagrams", p.Stats().Received)
		}
		time.Sleep(time.Millisecond)
	}
	p.Close() // rows channel closes once everything queued is parsed
	n, cut := 0, 0
	for r := range p.Rows() {
		switch {
		case r.Path == "/cut-by-ngin": // the line nginx cut off, recovered
			cut++
		case r.HostID != 12 || r.Status != 200:
			t.Fatalf("bad row %+v", r)
		default:
			n++
		}
	}
	st := p.Stats()
	if n != good || cut != 1 || st.ParseErrors != 1 || st.Salvaged != 1 || st.Truncated != 0 || st.DroppedRecv+st.DroppedParse != 0 {
		t.Errorf("rows=%d stats=%+v", n, st)
	}
	if _, err := os.Stat(opt.SocketPath); !os.IsNotExist(err) {
		t.Error("socket file not removed on close")
	}
}

func TestStaleSocketIsReplacedAndFullQueueDrops(t *testing.T) {
	opt := testOptions(t)
	opt.RowBuffer = 8
	// Leave a dead socket file behind, as a crashed process would.
	os.MkdirAll(filepath.Dir(opt.SocketPath), 0o750)
	dead, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: opt.SocketPath, Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	dead.Close()

	p, err := Listen(opt, quiet)
	if err != nil {
		t.Fatalf("stale socket should be replaced: %v", err)
	}
	p.Start()
	c, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: opt.SocketPath, Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	// Nobody reads Rows(): the pipeline must keep draining the socket and
	// count drops instead of blocking.
	for range 100 {
		c.Write([]byte(sample))
	}
	deadline := time.Now().Add(5 * time.Second)
	for p.Stats().DroppedParse != 92 {
		if time.Now().After(deadline) {
			t.Fatalf("stats: %+v", p.Stats())
		}
		time.Sleep(time.Millisecond)
	}
	p.Close()
}

// With a key, only lines that open with it count: the socket is open to
// nginx's worker group, which other programs may share.
func TestPipelineKey(t *testing.T) {
	opt := testOptions(t)
	opt.Key = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	p, err := Listen(opt, quiet)
	if err != nil {
		t.Fatal(err)
	}
	p.Start()
	c, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: opt.SocketPath, Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	keyed := strings.Replace(sample, `ngmym: {`, `ngmym: {"k":"`+opt.Key+`",`, 1)
	c.Write([]byte(keyed))
	c.Write([]byte(sample)) // no key: forged
	c.Write([]byte(strings.Replace(sample, `ngmym: {`, `ngmym: {"k":"wrong",`, 1)))
	deadline := time.Now().Add(5 * time.Second)
	for p.Stats().Received < 3 {
		if time.Now().After(deadline) {
			t.Fatalf("received %d datagrams", p.Stats().Received)
		}
		time.Sleep(time.Millisecond)
	}
	p.Close()
	n := 0
	for range p.Rows() {
		n++
	}
	if st := p.Stats(); n != 1 || st.Forged != 2 {
		t.Errorf("rows=%d stats=%+v", n, st)
	}
}
