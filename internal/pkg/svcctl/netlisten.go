package svcctl

import (
	"net"
)

func netListenLocalhost() (net.Listener, error) {
	return net.Listen("tcp4", "127.0.0.1:0")
}
