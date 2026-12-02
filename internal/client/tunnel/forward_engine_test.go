package tunnel

import (
	"bytes"
	"context"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

func TestParseForwardSpecs(t *testing.T) {
	got, err := ParseForwardSpecs([]string{
		"2888",
		"localhost:8080",
		"udp:127.0.0.1:7777",
		"both:192.168.1.50:9000",
		"tcp+udp::5050",
	})
	if err != nil {
		t.Fatalf("ParseForwardSpecs: %v", err)
	}
	want := []ForwardTarget{
		{Protocol: "tcp", LocalAddr: "127.0.0.1:2888"},
		{Protocol: "tcp", LocalAddr: "localhost:8080"},
		{Protocol: "udp", LocalAddr: "127.0.0.1:7777"},
		{Protocol: "both", LocalAddr: "192.168.1.50:9000"},
		{Protocol: "both", LocalAddr: "127.0.0.1:5050"},
	}
	if len(got) != len(want) {
		t.Fatalf("len=%d want %d (%+v)", len(got), len(want), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("idx %d got %+v want %+v", i, got[i], want[i])
		}
	}

	if _, err := ParseForwardSpecs([]string{"0"}); err == nil {
		t.Fatal("expected out-of-range port 0 to fail")
	}
	if _, err := ParseForwardSpecs([]string{"sctp:127.0.0.1:80"}); err == nil {
		t.Fatal("expected unsupported protocol prefix to fail")
	}
	if _, err := ParseForwardSpecs([]string{"1", "2", "3", "4", "5", "6", "7", "8", "9"}); err == nil {
		t.Fatal("expected >8 forward targets to fail")
	}
}

func TestServeTCPForwardBidirectional(t *testing.T) {
	// Simulated local backend service (e.g. localhost:2888 web/API server).
	localLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer localLn.Close()
	go func() {
		for {
			c, err := localLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	// Front listener simulating netstack.ListenTCP.
	frontLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var done sync.WaitGroup
	done.Add(1)
	go func() {
		defer done.Done()
		serveTCPForward(ctx, frontLn, localLn.Addr().String(), nil, 20001)
	}()

	cli, err := net.DialTimeout("tcp4", frontLn.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial front tcp: %v", err)
	}
	payload := []byte("GET /health HTTP/1.1\r\nHost: localhost:2888\r\n\r\n")
	if _, err := cli.Write(payload); err != nil {
		t.Fatalf("write: %v", err)
	}
	if cw, ok := cli.(tcpCloseWriter); ok {
		_ = cw.CloseWrite()
	}
	echoed, err := io.ReadAll(cli)
	_ = cli.Close()
	if err != nil {
		t.Fatalf("readall: %v", err)
	}
	if !bytes.Equal(echoed, payload) {
		t.Fatalf("tcp echo mismatch: got %q want %q", echoed, payload)
	}
	cancel()
	done.Wait()
}

func TestServeUDPForwardMultiClient(t *testing.T) {
	localPC, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer localPC.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := localPC.ReadFrom(buf)
			if err != nil {
				return
			}
			reply := append([]byte("ECHO:"), buf[:n]...)
			_, _ = localPC.WriteTo(reply, addr)
		}
	}()

	frontPC, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var done sync.WaitGroup
	done.Add(1)
	go func() {
		defer done.Done()
		serveUDPForward(ctx, frontPC, localPC.LocalAddr().String(), nil, 20002)
	}()

	for _, msg := range []string{"client-A-ping", "client-B-ping"} {
		c, err := net.Dial("udp4", frontPC.LocalAddr().String())
		if err != nil {
			t.Fatalf("dial front udp: %v", err)
		}
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := c.Write([]byte(msg)); err != nil {
			t.Fatalf("write udp: %v", err)
		}
		buf := make([]byte, 128)
		n, err := c.Read(buf)
		_ = c.Close()
		if err != nil {
			t.Fatalf("read udp: %v", err)
		}
		if string(buf[:n]) != "ECHO:"+msg {
			t.Fatalf("udp echo mismatch: got %q want %q", string(buf[:n]), "ECHO:"+msg)
		}
	}

	cancel()
	done.Wait()
}
