//go:build !darwin && !windows

package core

import (
	"context"
	"errors"
	"net"
)

// InvalidatePhysicalInterfaceCache is a no-op on unsupported platforms.
func InvalidatePhysicalInterfaceCache() {}

// DefaultPhysicalInterface is unsupported on this platform.
func DefaultPhysicalInterface() (string, int, error) {
	return "", 0, errors.New("当前系统不支持物理网卡旁路接口发现")
}

// DialPhysicalBypass is unsupported on this platform.
func DialPhysicalBypass(_ context.Context, _ string) (net.Conn, error) {
	return nil, errors.New("当前系统不支持物理网卡旁路拨号")
}
