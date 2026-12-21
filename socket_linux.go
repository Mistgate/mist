package mist

import (
	"crypto/tls"
	"math"
	"net"
	"syscall"
	"time"
)

// Linux UAPI linux/tcp.h. The frozen syscall package lacks these constants
// on some architectures.
const (
	tcpUserTimeout  = 18
	tcpNotSentLowat = 25
)

// Keep unsent bulk writes in user space where Mist can still prioritize
// probes. USER_TIMEOUT is a kernel backstop, not the switch timer. Do not
// preempt a radio pause or override values supplied by the caller's dialer.
func tunePathTCP(c net.Conn, stall time.Duration) {
	if tc, ok := c.(*tls.Conn); ok {
		c = tc.NetConn()
	}
	sc, ok := c.(syscall.Conn)
	if !ok {
		return
	}
	raw, err := sc.SyscallConn()
	if err != nil {
		return
	}
	if stall < 30*time.Millisecond {
		stall = 2500 * time.Millisecond
	}
	ms := min(int64(math.MaxInt32), max(int64(2000), 2*stall.Milliseconds()))
	// Platform support is optional. Unknown sockopts and restricted
	// descriptors must not turn a working connection into a path failure.
	_ = raw.Control(func(fd uintptr) {
		setDefault := func(opt, value int) {
			old, err := syscall.GetsockoptInt(int(fd), syscall.IPPROTO_TCP, opt)
			if err == nil && old == 0 {
				_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, opt, value)
			}
		}
		setDefault(tcpUserTimeout, int(ms))
		setDefault(tcpNotSentLowat, 32<<10)
	})
}
