//go:build !windows

package quictransport

import "syscall"

func enableDualStack(network, address string, c syscall.RawConn) error {
	var err error
	if e := c.Control(func(fd uintptr) { err = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, syscall.IPV6_V6ONLY, 0) }); e != nil {
		return e
	}
	return err
}
