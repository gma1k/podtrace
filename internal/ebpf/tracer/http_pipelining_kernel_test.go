//go:build bpf_loadtest && linux

package tracer

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cilium/ebpf/rlimit"

	"github.com/gma1k/podtrace/internal/config"
	"github.com/gma1k/podtrace/internal/events"
)

type pipelinedExchange struct {
	requests     []string
	responses    []string
	clientWrites [][]int
	serverBatch  bool
	exactReads   bool
}

func pipelinedGet(path string) string {
	return "GET " + path + " HTTP/1.1\r\nHost: pipeline.test\r\n\r\n"
}

func pipelinedPost(path, body string) string {
	return fmt.Sprintf("POST %s HTTP/1.1\r\nHost: pipeline.test\r\nContent-Length: %d\r\n\r\n%s", path, len(body), body)
}

func pipelinedResponse(status int, body string) string {
	return fmt.Sprintf("HTTP/1.1 %d OK\r\nContent-Length: %d\r\n\r\n%s", status, len(body), body)
}

func oneWrite(n int) [][]int {
	all := make([]int, n)
	for i := range all {
		all[i] = i
	}
	return [][]int{all}
}

func separateWrites(n int) [][]int {
	out := make([][]int, n)
	for i := range out {
		out[i] = []int{i}
	}
	return out
}

func runPipelinedExchange(t *testing.T, x pipelinedExchange) {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lis.Close() }()
	done := make(chan error, 1)
	go func() {
		conn, err := lis.Accept()
		if err != nil {
			done <- err
			return
		}
		defer func() { _ = conn.Close() }()
		if x.exactReads {
			for _, r := range x.requests {
				if _, err := io.ReadFull(conn, make([]byte, len(r))); err != nil {
					done <- err
					return
				}
			}
		} else {
			br := bufio.NewReader(conn)
			for range x.requests {
				req, err := http.ReadRequest(br)
				if err != nil {
					done <- err
					return
				}
				_, _ = io.Copy(io.Discard, req.Body)
			}
		}
		if x.serverBatch {
			_, err = conn.Write([]byte(strings.Join(x.responses, "")))
			done <- err
			return
		}
		for _, r := range x.responses {
			if _, err := conn.Write([]byte(r)); err != nil {
				done <- err
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
		done <- nil
	}()

	client, err := net.Dial("tcp", lis.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = client.Close() }()
	for _, group := range x.clientWrites {
		var b strings.Builder
		for _, i := range group {
			b.WriteString(x.requests[i])
		}
		if _, err := client.Write([]byte(b.String())); err != nil {
			t.Fatal(err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	total := 0
	for _, r := range x.responses {
		total += len(r)
	}
	_ = client.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(client, make([]byte, total)); err != nil {
		t.Fatalf("read responses: %v", err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

type pipelineCapture struct {
	tr    *Tracer
	ch    chan *events.Event
	mu    sync.Mutex
	drops map[string]int
}

func startPipelineTracer(t *testing.T) *pipelineCapture {
	t.Helper()
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Skipf("cannot raise memlock: %v", err)
	}
	tr, err := NewTracer()
	if err != nil {
		t.Skipf("cannot load the podtrace object here: %v", err)
	}
	t.Cleanup(func() { _ = tr.Stop() })
	tr.attachGlobalProtocolProbesOnce()
	c := &pipelineCapture{tr: tr, ch: make(chan *events.Event, 1<<15), drops: map[string]int{}}
	tr.SetDropReporter(func(reason string, n int) {
		c.mu.Lock()
		c.drops[reason] += n
		c.mu.Unlock()
	})
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	if err := tr.Start(ctx, c.ch); err != nil {
		t.Fatalf("Start: %v", err)
	}
	return c
}

type pairedResponse struct {
	status string
	count  int
}

func (c *pipelineCapture) responses(t *testing.T, stamp string, want []string) (map[string]*pairedResponse, []string) {
	t.Helper()
	got := map[string]*pairedResponse{}
	var targets []string
	record := func(ev *events.Event) {
		if !strings.Contains(ev.Target, stamp) {
			return
		}
		targets = append(targets, ev.Target)
		if ev.Type != events.EventHTTPResp {
			return
		}
		path := ev.Target[strings.Index(ev.Target, "/"):]
		r, ok := got[path]
		if !ok {
			r = &pairedResponse{status: ev.Details}
			got[path] = r
		}
		if r.status != ev.Details {
			t.Errorf("%s answered with %s on one side and %s on the other", path, r.status, ev.Details)
		}
		r.count++
	}
	settle := time.After(time.Second)
	deadline := time.After(10 * time.Second)
	settled := false
	for !settled || !bothSidesArrived(got, want) {
		select {
		case ev := <-c.ch:
			record(ev)
		case <-settle:
			settled = true
		case <-deadline:
			return got, targets
		}
	}
	for {
		select {
		case ev := <-c.ch:
			record(ev)
		default:
			return got, targets
		}
	}
}

func bothSidesArrived(got map[string]*pairedResponse, want []string) bool {
	for _, p := range want {
		if r, ok := got[p]; !ok || r.count < 2 {
			return false
		}
	}
	return true
}

func (c *pipelineCapture) dropsOf(reason string) int {
	c.tr.pollHTTPPipelineDrops()
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.drops[reason]
}

func stampedPaths(stamp, name string, n int) []string {
	paths := make([]string, n)
	for i := range paths {
		paths[i] = fmt.Sprintf("/%s-%s-%d", name, stamp, i)
	}
	return paths
}

func assertPairedInOrder(t *testing.T, got map[string]*pairedResponse, paths []string, statuses []int) {
	t.Helper()
	for i, p := range paths {
		r, ok := got[p]
		if !ok {
			t.Errorf("%s: no response was paired with it", p)
			continue
		}
		if want := fmt.Sprint(statuses[i]); r.status != want {
			t.Errorf("%s paired with status %s, want %s: a response was matched to the wrong request", p, r.status, want)
		}
		if r.count != 2 {
			t.Errorf("%s paired %d times, want once on the client and once on the server", p, r.count)
		}
	}
}

func TestKernelPipelinedRequestsPairWithTheirOwnResponses(t *testing.T) {
	c := startPipelineTracer(t)
	stamp := fmt.Sprint(time.Now().UnixNano())

	cases := []struct {
		name   string
		writes func(int) [][]int
		batch  bool
		post   bool
	}{
		{"separate", separateWrites, false, false},
		{"onewrite", oneWrite, true, false},
		{"posts", oneWrite, true, true},
	}
	for _, tc := range cases {
		paths := stampedPaths(stamp, tc.name, 4)
		var requests, responses []string
		statuses := make([]int, len(paths))
		for i, p := range paths {
			statuses[i] = 200 + i
			if tc.post {
				requests = append(requests, pipelinedPost(p, fmt.Sprintf("payload-%08d", i)))
			} else {
				requests = append(requests, pipelinedGet(p))
			}
			responses = append(responses, pipelinedResponse(statuses[i], "ok\n"))
		}
		runPipelinedExchange(t, pipelinedExchange{
			requests: requests, responses: responses,
			clientWrites: tc.writes(len(requests)), serverBatch: tc.batch,
		})
		got, _ := c.responses(t, stamp, paths)
		t.Run(tc.name, func(t *testing.T) { assertPairedInOrder(t, got, paths, statuses) })
	}
}

func TestKernelAPipelinedHEADResponseHasNoBody(t *testing.T) {
	c := startPipelineTracer(t)
	stamp := fmt.Sprint(time.Now().UnixNano())
	paths := stampedPaths(stamp, "head", 3)
	requests := []string{
		pipelinedGet(paths[0]),
		strings.Replace(pipelinedGet(paths[1]), "GET ", "HEAD ", 1),
		pipelinedGet(paths[2]),
	}
	responses := []string{
		pipelinedResponse(200, "ok\n"),
		"HTTP/1.1 201 OK\r\nContent-Length: 5\r\n\r\n",
		pipelinedResponse(202, "ok\n"),
	}
	runPipelinedExchange(t, pipelinedExchange{
		requests: requests, responses: responses, clientWrites: oneWrite(3), serverBatch: true,
	})
	got, _ := c.responses(t, stamp, paths)
	assertPairedInOrder(t, got, paths, []int{200, 201, 202})
}

func TestKernelPipelinedBodiesCannotForgeMessages(t *testing.T) {
	c := startPipelineTracer(t)
	stamp := fmt.Sprint(time.Now().UnixNano())
	paths := stampedPaths(stamp, "forge", 2)
	evil := "/evil-" + stamp
	requests := []string{
		pipelinedPost(paths[0], pipelinedGet(evil)),
		pipelinedGet(paths[1]),
	}
	responses := []string{
		pipelinedResponse(200, "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n"),
		pipelinedResponse(201, "ok\n"),
	}
	runPipelinedExchange(t, pipelinedExchange{
		requests: requests, responses: responses, clientWrites: oneWrite(2), serverBatch: true,
	})
	got, targets := c.responses(t, stamp, paths)
	for _, target := range targets {
		if strings.Contains(target, evil) {
			t.Errorf("a request body was reported as request %q", target)
		}
	}
	assertPairedInOrder(t, got, paths, []int{200, 201})
}

func TestKernelMessagesPastTheFramingCapAreCounted(t *testing.T) {
	c := startPipelineTracer(t)
	stamp := fmt.Sprint(time.Now().UnixNano())
	paths := stampedPaths(stamp, "cap", 6)
	var requests, responses []string
	statuses := make([]int, len(paths))
	for i, p := range paths {
		statuses[i] = 210 + i
		requests = append(requests, pipelinedGet(p))
		responses = append(responses, pipelinedResponse(statuses[i], "ok\n"))
	}
	runPipelinedExchange(t, pipelinedExchange{
		requests: requests, responses: responses, clientWrites: oneWrite(6), serverBatch: true,
	})
	got, _ := c.responses(t, stamp, paths[:4])
	assertPairedInOrder(t, got, paths[:4], statuses[:4])
	for _, p := range paths[4:] {
		if r, ok := got[p]; ok {
			t.Errorf("%s past the cap was paired with status %s; only the first four may be", p, r.status)
		}
	}
	if n := c.dropsOf(httpPipelineCapReason); n < 1 {
		t.Errorf("%s = %d, want the messages past the cap counted", httpPipelineCapReason, n)
	}
}

func TestKernelAFullPipelineQueueIsCounted(t *testing.T) {
	c := startPipelineTracer(t)
	stamp := fmt.Sprint(time.Now().UnixNano())
	paths := stampedPaths(stamp, "full", 10)
	var requests, responses []string
	statuses := make([]int, len(paths))
	for i, p := range paths {
		statuses[i] = 210 + i
		requests = append(requests, pipelinedGet(p))
		responses = append(responses, pipelinedResponse(statuses[i], "ok\n"))
	}
	runPipelinedExchange(t, pipelinedExchange{
		requests: requests, responses: responses, clientWrites: separateWrites(10), exactReads: true,
	})
	got, _ := c.responses(t, stamp, paths[:9])
	assertPairedInOrder(t, got, paths[:9], statuses[:9])
	if r, ok := got[paths[9]]; ok {
		t.Errorf("%s did not fit the queue but was paired with status %s", paths[9], r.status)
	}
	if n := c.dropsOf(httpPipelineFullReason); n < 1 {
		t.Errorf("%s = %d, want the request that did not fit counted", httpPipelineFullReason, n)
	}
}

func serveFirstByteSplit(t *testing.T, requests, responses []string, pipelined bool) {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lis.Close() }()
	done := make(chan error, 1)
	go func() {
		conn, err := lis.Accept()
		if err != nil {
			done <- err
			return
		}
		defer func() { _ = conn.Close() }()
		if _, err := io.ReadFull(conn, make([]byte, len(requests[0]))); err != nil {
			done <- err
			return
		}
		if !pipelined {
			if _, err := conn.Write([]byte(responses[0])); err != nil {
				done <- err
				return
			}
		}
		rest := strings.Join(requests[1:], "")
		if _, err := io.ReadFull(conn, make([]byte, 1)); err != nil {
			done <- err
			return
		}
		if _, err := io.ReadFull(conn, make([]byte, len(rest)-1)); err != nil {
			done <- err
			return
		}
		from := 1
		if pipelined {
			from = 0
		}
		for _, r := range responses[from:] {
			if _, err := conn.Write([]byte(r)); err != nil {
				done <- err
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
		done <- nil
	}()

	client, err := net.Dial("tcp", lis.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = client.Close() }()
	_ = client.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := client.Write([]byte(requests[0])); err != nil {
		t.Fatal(err)
	}
	if !pipelined {
		if _, err := io.ReadFull(client, make([]byte, len(responses[0]))); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(20 * time.Millisecond)
	if _, err := client.Write([]byte(strings.Join(requests[1:], ""))); err != nil {
		t.Fatal(err)
	}
	total := 0
	for i, r := range responses {
		if pipelined || i > 0 {
			total += len(r)
		}
	}
	if _, err := io.ReadFull(client, make([]byte, total)); err != nil {
		t.Fatalf("read responses: %v", err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestKernelARequestWhoseFirstByteWasReadAloneIsStillSeen(t *testing.T) {
	c := startPipelineTracer(t)
	stamp := fmt.Sprint(time.Now().UnixNano())
	for _, pipelined := range []bool{true, false} {
		name := "keepalive"
		if pipelined {
			name = "pipelined"
		}
		paths := stampedPaths(stamp, "split-"+name, 3)
		var requests, responses []string
		statuses := make([]int, len(paths))
		for i, p := range paths {
			statuses[i] = 200 + i
			requests = append(requests, pipelinedGet(p))
			responses = append(responses, pipelinedResponse(statuses[i], "ok\n"))
		}
		serveFirstByteSplit(t, requests, responses, pipelined)
		got, _ := c.responses(t, stamp, paths)
		t.Run(name, func(t *testing.T) { assertPairedInOrder(t, got, paths, statuses) })
	}
}

func runChunkedExchange(t *testing.T, clientChunks, serverChunks []string) {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lis.Close() }()
	done := make(chan error, 1)
	go func() {
		conn, err := lis.Accept()
		if err != nil {
			done <- err
			return
		}
		defer func() { _ = conn.Close() }()
		for _, chunk := range clientChunks {
			if _, err := io.ReadFull(conn, make([]byte, len(chunk))); err != nil {
				done <- err
				return
			}
		}
		for _, chunk := range serverChunks {
			if _, err := conn.Write([]byte(chunk)); err != nil {
				done <- err
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
		done <- nil
	}()

	client, err := net.Dial("tcp", lis.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = client.Close() }()
	for _, chunk := range clientChunks {
		if _, err := client.Write([]byte(chunk)); err != nil {
			t.Fatal(err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	_ = client.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(client, make([]byte, len(strings.Join(serverChunks, "")))); err != nil {
		t.Fatalf("read responses: %v", err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestKernelPipelinedMessagesStartOnlyWhereThePreviousOneEnded(t *testing.T) {
	c := startPipelineTracer(t)
	stamp := fmt.Sprint(time.Now().UnixNano())

	evil := "/evil-" + stamp
	bodyPaths := stampedPaths(stamp, "request-body", 2)
	forgedBody := pipelinedGet(evil)
	runChunkedExchange(t,
		[]string{
			fmt.Sprintf("POST %s HTTP/1.1\r\nHost: pipeline.test\r\nContent-Length: %d\r\n\r\n", bodyPaths[0], len(forgedBody)),
			forgedBody,
			pipelinedGet(bodyPaths[1]),
		},
		[]string{pipelinedResponse(200, "ok\n"), pipelinedResponse(201, "ok\n")},
	)
	got, targets := c.responses(t, stamp, bodyPaths)
	t.Run("request-body", func(t *testing.T) {
		for _, target := range targets {
			if strings.Contains(target, evil) {
				t.Errorf("a request body written on its own was reported as request %q", target)
			}
		}
		assertPairedInOrder(t, got, bodyPaths, []int{200, 201})
	})

	responsePaths := stampedPaths(stamp, "response-body", 2)
	forgedResponse := "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n"
	runChunkedExchange(t,
		[]string{pipelinedGet(responsePaths[0]) + pipelinedGet(responsePaths[1])},
		[]string{
			fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n", len(forgedResponse)),
			forgedResponse,
			pipelinedResponse(201, "ok\n"),
		},
	)
	got, _ = c.responses(t, stamp, responsePaths)
	t.Run("response-body", func(t *testing.T) { assertPairedInOrder(t, got, responsePaths, []int{200, 201}) })

	resyncPaths := stampedPaths(stamp, "resync", 3)
	body := strings.Repeat("b", 3000)
	first := pipelinedResponse(200, body)
	runChunkedExchange(t,
		[]string{pipelinedGet(resyncPaths[0]) + pipelinedGet(resyncPaths[1]) + pipelinedGet(resyncPaths[2])},
		[]string{
			first[:len(first)-1000],
			first[len(first)-1000:] + pipelinedResponse(201, "ok\n") + pipelinedResponse(202, "ok\n"),
		},
	)
	got, _ = c.responses(t, stamp, resyncPaths)
	t.Run("resync", func(t *testing.T) { assertPairedInOrder(t, got, resyncPaths, []int{200, 201, 202}) })
}

func TestKernelHTTPEventsCarryTheUserStackOfTheirCaller(t *testing.T) {
	origFloor := config.MinLatencyForStackNS
	config.MinLatencyForStackNS = 0
	t.Cleanup(func() { config.MinLatencyForStackNS = origFloor })
	c := startPipelineTracer(t)
	stamp := fmt.Sprint(time.Now().UnixNano())
	paths := stampedPaths(stamp, "stack", 2)
	runPipelinedExchange(t, pipelinedExchange{
		requests:     []string{pipelinedGet(paths[0]), pipelinedGet(paths[1])},
		responses:    []string{pipelinedResponse(200, "ok\n"), pipelinedResponse(201, "ok\n")},
		clientWrites: oneWrite(2),
		serverBatch:  true,
	})
	time.Sleep(time.Second)
	withStack := map[events.EventType]int{}
	without := map[events.EventType]int{}
	for drained := false; !drained; {
		select {
		case ev := <-c.ch:
			if !strings.Contains(ev.Target, paths[0]) {
				continue
			}
			if len(ev.Stack) > 0 {
				withStack[ev.Type]++
			} else {
				without[ev.Type]++
			}
		default:
			drained = true
		}
	}
	for _, typ := range []events.EventType{events.EventHTTPReq, events.EventHTTPResp} {
		if withStack[typ] == 0 {
			t.Errorf("%v events for the first message of a buffer carry no user stack (%d without one)", typ, without[typ])
		}
	}
}
