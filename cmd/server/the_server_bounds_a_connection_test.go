package main

import (
	"io"
	"net"
	"os"
	"os/exec"
	"testing"
	"time"
)

// Run again with this set, the test program is the service itself.
func TestMain(m *testing.M) {
	if os.Getenv("RUN_THE_SERVICE") != "" {
		main()
		return
	}
	os.Exit(m.Run())
}

// The program as it runs, and not only the server it is built from, ends a
// connection whose request never comes.
func TestTheServiceEndsAConnectionThatNeverAsks(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	ln.Close()
	cmd := exec.Command(os.Args[0])
	cmd.Env = append(os.Environ(), "RUN_THE_SERVICE=1", "HOST=127.0.0.1", "PORT="+port, "WW_DATA_DIR="+t.TempDir())
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { cmd.Process.Kill(); cmd.Wait() }()
	var c net.Conn
	for i := 0; ; i++ {
		if c, err = net.Dial("tcp", "127.0.0.1:"+port); err == nil {
			break
		}
		if i == 100 {
			t.Fatal(err)
		}
		time.Sleep(100 * time.Millisecond)
	}
	defer c.Close()
	io.WriteString(c, "GET /health HTTP/1.1\r\n")
	c.SetReadDeadline(time.Now().Add(20 * time.Second))
	if _, err := io.ReadAll(c); err != nil {
		t.Fatalf("still connected after 20 seconds: %v", err)
	}
}
