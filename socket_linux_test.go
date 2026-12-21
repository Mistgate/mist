package mist

import (
	"net"
	"syscall"
	"testing"
	"time"
)

func TestPathSocketLimits(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	conn, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	raw, err := conn.(*net.TCPConn).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	read := func(opt int) int {
		t.Helper()
		var value int
		var getErr error
		if err := raw.Control(func(fd uintptr) {
			value, getErr = syscall.GetsockoptInt(int(fd), syscall.IPPROTO_TCP, opt)
		}); err != nil {
			t.Fatal(err)
		}
		if getErr == syscall.ENOPROTOOPT {
			t.Skipf("kernel lacks TCP option %d", opt)
		}
		if getErr != nil {
			t.Fatal(getErr)
		}
		return value
	}
	tunePathTCP(conn, 0)
	if timeout, lowat := read(tcpUserTimeout), read(tcpNotSentLowat); timeout != 5000 || lowat != 32<<10 {
		t.Fatalf("timeout=%dms lowat=%d", timeout, lowat)
	}
	tunePathTCP(conn, 9*time.Second)
	if read(tcpUserTimeout) != 5000 {
		t.Fatal("overrode a nonzero TCP_USER_TIMEOUT")
	}
}
