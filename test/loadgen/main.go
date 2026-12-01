// Command loadgen sends nginx-style access log datagrams to the ngmym socket at
// a fixed rate. Like nginx it never blocks: a full socket queue is a drop.
package main

import (
	"errors"
	"flag"
	"fmt"
	"math/rand/v2"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

func main() {
	socket := flag.String("socket", "/run/ngmym/access.sock", "ngmym access log socket")
	rate := flag.Int("rate", 50_000, "lines per second in total")
	dur := flag.Duration("duration", 10*time.Second, "how long to send")
	senders := flag.Int("senders", 4, "concurrent senders (think nginx workers)")
	hosts := flag.Int("hosts", 20, "distinct host ids")
	flag.Parse()

	var sent, dropped atomic.Uint64
	var wg sync.WaitGroup
	start := time.Now()
	for s := range *senders {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := send(*socket, *rate / *senders, *dur, *hosts, uint64(s), &sent, &dropped); err != nil {
				fmt.Fprintln(os.Stderr, "loadgen:", err)
				os.Exit(1)
			}
		}()
	}
	wg.Wait()
	el := time.Since(start).Seconds()
	fmt.Printf("sent=%d dropped=%d elapsed=%.1fs rate=%.0f/s\n", sent.Load(), dropped.Load(), el, float64(sent.Load())/el)
}

func send(socket string, rate int, dur time.Duration, hosts int, seed uint64, sent, dropped *atomic.Uint64) error {
	conn, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: socket, Net: "unixgram"})
	if err != nil {
		return err
	}
	defer conn.Close()
	rc, err := conn.SyscallConn()
	if err != nil {
		return err
	}
	rng := rand.New(rand.NewPCG(seed, 42))
	buf := make([]byte, 0, 2048)
	start := time.Now()
	const tick = 5 * time.Millisecond
	var total int
	for now := start; now.Sub(start) < dur; now = time.Now() {
		// Send what is due by now, then sleep one tick.
		due := int(now.Sub(start).Seconds() * float64(rate))
		for ; total < due; total++ {
			buf = line(buf[:0], rng, hosts, time.Now())
			var werr error
			// Returning true makes Go hand back EAGAIN instead of waiting
			// for the socket: fire and forget, as nginx does.
			rc.Write(func(fd uintptr) bool {
				_, werr = syscall.Write(int(fd), buf)
				return true
			})
			switch {
			case werr == nil:
				sent.Add(1)
			case errors.Is(werr, syscall.EAGAIN), errors.Is(werr, syscall.ENOBUFS):
				dropped.Add(1)
			default:
				return werr
			}
		}
		time.Sleep(tick)
	}
	return nil
}

var (
	methods  = []string{"GET", "GET", "GET", "GET", "POST", "PUT", "DELETE", "HEAD"}
	statuses = []int{200, 200, 200, 200, 200, 200, 204, 301, 304, 400, 404, 404, 500, 502}
	paths    = []string{"/", "/api/v1/users", "/api/v1/orders", "/static/app.js", "/static/app.css", "/login", "/img/logo.png", "/health"}
	agents   = []string{
		"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15",
		"curl/8.5.0", "Go-http-client/2.0",
	}
)

func line(b []byte, rng *rand.Rand, hosts int, now time.Time) []byte {
	host := rng.IntN(hosts) + 1
	rt := rng.ExpFloat64() * 0.05
	ut, us, addr := "-", "-", "-"
	if rng.IntN(10) > 0 {
		ut, us, addr = fmt.Sprintf("%.3f", rt*0.9), "200", fmt.Sprintf("10.0.0.%d:8080", host)
	}
	b = append(b, "<190>"...)
	b = now.AppendFormat(b, time.Stamp)
	b = append(b, " ngmym: "...)
	return fmt.Appendf(b, `{"t":%d.%03d,"h":"%d","host":"site%d.example.com","ip":"203.0.%d.%d",`+
		`"m":"%s","u":"%s?id=%d","p":"HTTP/2.0","sch":"https",`+
		`"s":%d,"bs":%d,"bbs":%d,"rl":%d,`+
		`"rt":%.3f,"ut":"%s","us":"%s",`+
		`"ua_addr":"%s","cs":"-","tls":"TLSv1.3",`+
		`"ref":"https://site%d.example.com/","ua":"%s","rid":"%016x%016x"}`,
		now.Unix(), now.Nanosecond()/1e6, host, host, rng.IntN(256), rng.IntN(256),
		methods[rng.IntN(len(methods))], paths[rng.IntN(len(paths))], rng.IntN(100000),
		statuses[rng.IntN(len(statuses))], 300+rng.IntN(50000), rng.IntN(50000), 200+rng.IntN(800),
		rt, ut, us, addr, host, agents[rng.IntN(len(agents))], rng.Uint64(), rng.Uint64())
}
