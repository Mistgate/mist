//go:build !linux

package mist

import (
	"net"
	"time"
)

func tunePathTCP(net.Conn, time.Duration) {}
