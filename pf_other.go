//go:build !darwin

package main

import (
	"context"
	"errors"
	"net"
)

const (
	transparentLoopbackIP    = "127.0.0.2"
	transparentListenPort    = "42180"
	transparentListenPortNum = 42180
)

func runPFHelper(_ context.Context, _ []string) error {
	return errors.New("pf-helper is only supported on macOS")
}

func pfHelperAvailable() bool {
	return false
}

func registerLoopbackIP(_ string) error {
	return nil
}

func lookupOriginalDest(_ *net.TCPConn) (string, uint16, error) {
	return "", 0, errors.New("transparent port lookup is only supported on macOS")
}

func installPFHelper(_ context.Context, _ int) error {
	return nil
}

func disablePFHelper(_ context.Context) error {
	return nil
}
