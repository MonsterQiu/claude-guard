//go:build darwin

package core

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

const (
	physIfCacheTTL   = 5 * time.Second
	darwinRTFIfScope = 0x1000000 // RTF_IFSCOPE from <net/route.h> on Darwin
)

var (
	physIfMu       sync.Mutex
	physIfName     string
	physIfIdx      int
	physIfCachedAt time.Time
)

// InvalidatePhysicalInterfaceCache clears the cached default physical interface index.
func InvalidatePhysicalInterfaceCache() {
	physIfMu.Lock()
	physIfName = ""
	physIfIdx = 0
	physIfCachedAt = time.Time{}
	physIfMu.Unlock()
}

// DefaultPhysicalInterface returns the name and OS index of the default non-TUN physical
// network interface (e.g. en0) on macOS using the kernel routing RIB (zero subprocesses).
func DefaultPhysicalInterface() (string, int, error) {
	physIfMu.Lock()
	if physIfIdx > 0 && time.Since(physIfCachedAt) < physIfCacheTTL {
		name, idx := physIfName, physIfIdx
		physIfMu.Unlock()
		return name, idx, nil
	}
	physIfMu.Unlock()

	name, idx, err := findDarwinPhysicalInterface()
	if err != nil {
		return "", 0, err
	}

	physIfMu.Lock()
	physIfName = name
	physIfIdx = idx
	physIfCachedAt = time.Now()
	physIfMu.Unlock()
	return name, idx, nil
}

// DialPhysicalBypass dials addr over TCP explicitly bound to the default non-TUN physical
// interface using macOS IP_BOUND_IF / IPV6_BOUND_IF, bypassing active TUN virtual interfaces.
func DialPhysicalBypass(ctx context.Context, addr string) (net.Conn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	host, _, err := net.SplitHostPort(addr)
	if err == nil && isLoopbackHost(host) {
		return nil, errors.New("物理网卡旁路不支持回环地址")
	}

	_, ifIdx, err := DefaultPhysicalInterface()
	if err != nil {
		return nil, err
	}

	d := net.Dialer{
		Timeout: 5 * time.Second,
		Control: func(network, _ string, c syscall.RawConn) error {
			var sockErr error
			ctrlErr := c.Control(func(fd uintptr) {
				if strings.HasPrefix(network, "tcp6") || strings.HasPrefix(network, "udp6") {
					sockErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_BOUND_IF, ifIdx)
				} else {
					sockErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_BOUND_IF, ifIdx)
				}
			})
			if ctrlErr != nil {
				return ctrlErr
			}
			return sockErr
		},
	}
	return d.DialContext(ctx, "tcp", addr)
}

func findDarwinPhysicalInterface() (string, int, error) {
	if rib, err := route.FetchRIB(syscall.AF_INET, route.RIBTypeRoute, 0); err == nil {
		if msgs, err := route.ParseRIB(route.RIBTypeRoute, rib); err == nil {
			if name, idx, ok := selectDarwinRIBInterface(msgs, isDarwinDefaultV4Route, net.InterfaceByIndex, ifaceHasRoutableIP); ok {
				return name, idx, nil
			}
		}
	}

	// Fallback to IPv6 default route RIB for IPv6-only (NAT64/DNS64) networks.
	if rib6, err := route.FetchRIB(syscall.AF_INET6, route.RIBTypeRoute, 0); err == nil {
		if msgs6, err := route.ParseRIB(route.RIBTypeRoute, rib6); err == nil {
			if name, idx, ok := selectDarwinRIBInterface(msgs6, isDarwinDefaultV6Route, net.InterfaceByIndex, ifaceHasRoutableIP); ok {
				return name, idx, nil
			}
		}
	}

	// Fallback: inspect live interfaces for an active physical NIC (preferring en0, en1, en*).
	ifaces, err := net.Interfaces()
	if err != nil {
		return "", 0, fmt.Errorf("未找到可用的物理网络接口: %w", err)
	}
	var fallback *net.Interface
	for i := range ifaces {
		iface := &ifaces[i]
		if !isUsableDarwinPhysicalIface(iface) {
			continue
		}
		if !ifaceHasRoutableIP(iface) {
			continue
		}
		if iface.Name == "en0" {
			return iface.Name, iface.Index, nil
		}
		if fallback == nil || (strings.HasPrefix(iface.Name, "en") && !strings.HasPrefix(fallback.Name, "en")) {
			fallback = iface
		}
	}
	if fallback != nil {
		return fallback.Name, fallback.Index, nil
	}
	return "", 0, errors.New("未找到可用的非 TUN 物理网络接口")
}

// selectDarwinRIBInterface selects the best non-TUN physical interface from a Darwin RIB dump:
// prefers unscoped default routes (RTF_IFSCOPE == 0) whose interface passes hasRoutableIP,
// falling back to scoped default routes (RTF_IFSCOPE != 0) with a routable IP.
func selectDarwinRIBInterface(
	msgs []route.Message,
	isDefault func(*route.RouteMessage) bool,
	lookupIface func(int) (*net.Interface, error),
	hasRoutableIP func(*net.Interface) bool,
) (string, int, bool) {
	var scopedFallback *net.Interface
	for _, m := range msgs {
		rm, ok := m.(*route.RouteMessage)
		if !ok || rm.Index <= 0 {
			continue
		}
		if rm.Flags&syscall.RTF_UP == 0 || rm.Flags&syscall.RTF_GATEWAY == 0 || rm.Flags&syscall.RTF_HOST != 0 {
			continue
		}
		if !isDefault(rm) {
			continue
		}
		iface, err := lookupIface(rm.Index)
		if err != nil || !isUsableDarwinPhysicalIface(iface) {
			continue
		}
		if hasRoutableIP != nil && !hasRoutableIP(iface) {
			continue
		}
		if rm.Flags&darwinRTFIfScope == 0 {
			return iface.Name, iface.Index, true
		}
		if scopedFallback == nil {
			scopedFallback = iface
		}
	}
	if scopedFallback != nil {
		return scopedFallback.Name, scopedFallback.Index, true
	}
	return "", 0, false
}

func isDarwinDefaultV4Route(rm *route.RouteMessage) bool {
	if len(rm.Addrs) <= syscall.RTAX_DST {
		return false
	}
	dst, ok := rm.Addrs[syscall.RTAX_DST].(*route.Inet4Addr)
	if !ok || dst.IP != [4]byte{0, 0, 0, 0} {
		return false
	}
	if len(rm.Addrs) > syscall.RTAX_NETMASK && rm.Addrs[syscall.RTAX_NETMASK] != nil {
		if mask, ok := rm.Addrs[syscall.RTAX_NETMASK].(*route.Inet4Addr); ok {
			// Skip TUN split routes like 0.0.0.0/1 (mask 128.0.0.0).
			if mask.IP != [4]byte{0, 0, 0, 0} {
				return false
			}
		}
	}
	return true
}

func isDarwinDefaultV6Route(rm *route.RouteMessage) bool {
	if len(rm.Addrs) <= syscall.RTAX_DST {
		return false
	}
	dst, ok := rm.Addrs[syscall.RTAX_DST].(*route.Inet6Addr)
	if !ok || dst.IP != ([16]byte{}) {
		return false
	}
	if len(rm.Addrs) > syscall.RTAX_NETMASK && rm.Addrs[syscall.RTAX_NETMASK] != nil {
		if mask, ok := rm.Addrs[syscall.RTAX_NETMASK].(*route.Inet6Addr); ok {
			// Skip TUN split routes like ::/1 (mask 8000::).
			if mask.IP != ([16]byte{}) {
				return false
			}
		}
	}
	return true
}

func isUsableDarwinPhysicalIface(iface *net.Interface) bool {
	if iface == nil || iface.Index <= 0 {
		return false
	}
	if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
		return false
	}
	return !isNonPhysicalDarwinName(iface.Name)
}

func isNonPhysicalDarwinName(name string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	for _, prefix := range []string{
		"lo", "utun", "tun", "tap", "ipsec", "ppp",
		"awdl", "llw", "anpi", "ap", "gif", "stf",
		"bridge", "vmnet", "vmenet", "feth", "pktap", "xhc", "iptap",
	} {
		if strings.HasPrefix(n, prefix) {
			return true
		}
	}
	return false
}

func ifaceHasRoutableIP(iface *net.Interface) bool {
	addrs, err := iface.Addrs()
	if err != nil {
		return false
	}
	for _, a := range addrs {
		var ip net.IP
		switch v := a.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		}
		if ip == nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() {
			continue
		}
		if isFakeIPAddr(ip) {
			continue
		}
		return true
	}
	return false
}
