package main

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"time"
)

func serve(protocols *http.Protocols) string {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok") })
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	srv := &http.Server{Handler: mux, Protocols: protocols, ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	return "http://" + ln.Addr().String()
}

func get(c *http.Client, url string, wantProto int) {
	resp, err := c.Get(url)
	if err != nil {
		panic(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.ProtoMajor != wantProto {
		panic(fmt.Sprintf("%s answered over HTTP/%d", url, resp.ProtoMajor))
	}
}

func main() {
	seconds, err := strconv.Atoi(os.Args[1])
	if err != nil {
		panic(err)
	}
	var h1, h2 http.Protocols
	h1.SetHTTP1(true)
	h2.SetUnencryptedHTTP2(true)
	h1URL, h2URL := serve(&h1), serve(&h2)
	h1Client := &http.Client{Transport: &http.Transport{Protocols: &h1}}
	h2Client := &http.Client{Transport: &http.Transport{Protocols: &h2}}
	get(h1Client, h1URL+"/warmup", 1)
	get(h2Client, h2URL+"/warmup", 2)

	fmt.Println("ready")
	_, _ = bufio.NewReader(os.Stdin).ReadString('\n')

	counts := map[string]int{}
	deadline := time.Now().Add(time.Duration(seconds) * time.Second)
	for i := 0; time.Now().Before(deadline); i++ {
		get(h1Client, fmt.Sprintf("%s/h1/item/%d", h1URL, i), 1)
		counts["/h1/item"]++
		get(h2Client, fmt.Sprintf("%s/h2/item/%d", h2URL, i), 2)
		counts["/h2/item"]++
	}
	fmt.Printf("/h1/item %d\n/h2/item %d\n", counts["/h1/item"], counts["/h2/item"])
}
