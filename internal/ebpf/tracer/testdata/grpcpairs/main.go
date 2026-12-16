package main

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

type rawCodec struct{}

func (rawCodec) Marshal(v any) ([]byte, error) { return *(v.(*[]byte)), nil }
func (rawCodec) Unmarshal(data []byte, v any) error {
	*(v.(*[]byte)) = append([]byte(nil), data...)
	return nil
}
func (rawCodec) Name() string { return "raw" }

func echo(_ any, stream grpc.ServerStream) error {
	var msg []byte
	if err := stream.RecvMsg(&msg); err != nil {
		return err
	}
	out := []byte("ok")
	return stream.SendMsg(&out)
}

func main() {
	seconds, _ := strconv.Atoi(os.Args[1])
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		os.Exit(2)
	}
	srv := grpc.NewServer(grpc.ForceServerCodec(rawCodec{}), grpc.UnknownServiceHandler(echo))
	go func() { _ = srv.Serve(lis) }()
	defer srv.Stop()

	const conns = 4
	clients := make([]*grpc.ClientConn, conns)
	for i := range clients {
		c, err := grpc.NewClient(lis.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()),
			grpc.WithDefaultCallOptions(grpc.ForceCodec(rawCodec{})))
		if err != nil {
			os.Exit(2)
		}
		in, out := []byte("warm"), []byte{}
		if err := c.Invoke(context.Background(), "/demo.Warmup/Call", &in, &out); err != nil {
			os.Exit(2)
		}
		clients[i] = c
	}
	fmt.Println("ready")
	_, _ = bufio.NewReader(os.Stdin).ReadString('\n')

	deadline := time.Now().Add(time.Duration(seconds) * time.Second)
	var counts [conns]atomic.Int64
	var wg sync.WaitGroup
	for i, c := range clients {
		method := fmt.Sprintf("/demo.Conn%d/Call", i)
		for w := 0; w <= i; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for time.Now().Before(deadline) {
					in, out := []byte("hi"), []byte{}
					if err := c.Invoke(context.Background(), method, &in, &out); err == nil {
						counts[i].Add(1)
					}
					time.Sleep(time.Millisecond)
				}
			}()
		}
	}
	wg.Wait()
	for i := range counts {
		fmt.Printf("/demo.Conn%d/Call %d\n", i, counts[i].Load())
	}
}
