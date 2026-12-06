//go:build windows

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
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	windowsIPUnicastIF   = 31 // IP_UNICAST_IF (IPv4 requires network byte order / big-endian uint32)
	windowsIPv6UnicastIF = 31 // IPV6_UNICAST_IF (IPv6 requires host byte order uint32)

	winIfTypeEthernet    = 6
	winIfTypeLoopback    = 24
	winIfTypePropVirtual = 53
	winIfTypeIEEE80211   = 71
	winIfTypeTunnel      = 131

	physIfCacheTTL = 5 * time.Second
)

var (
	modIPHlpAPI           = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetIpForwardTable = modIPHlpAPI.NewProc("GetIpForwardTable")
)

type mibIPForwardRow struct {
	ForwardDest      uint32
	ForwardMask      uint32
	ForwardPolicy    uint32
	ForwardNextHop   uint32
	ForwardIfIndex   uint32
	ForwardType      uint32
	ForwardProto     uint32
	ForwardAge       uint32
	ForwardNextHopAS uint32
	ForwardMetric1   uint32
	ForwardMetric2   uint32
	ForwardMetric3   uint32
	ForwardMetric4   uint32
	ForwardMetric5   uint32
}

type winPhysicalAdapter struct {
	name    string
	v4Index uint32
	v6Index uint32
	ifType  uint32
}

var (
	physIfMu       sync.Mutex
	physCached     winPhysicalAdapter
	physIfCachedAt time.Time
)

// InvalidatePhysicalInterfaceCache clears the cached default physical interface on Windows.
func InvalidatePhysicalInterfaceCache() {
	physIfMu.Lock()
	physCached = winPhysicalAdapter{}
	physIfCachedAt = time.Time{}
	physIfMu.Unlock()
}

// DefaultPhysicalInterface returns the friendly name and IPv4 interface index of the default
// non-TUN physical network adapter on Windows.
func DefaultPhysicalInterface() (string, int, error) {
	ad, err := getWindowsPhysicalAdapter()
	if err != nil {
		return "", 0, err
	}
	return ad.name, int(ad.v4Index), nil
}

func getWindowsPhysicalAdapter() (winPhysicalAdapter, error) {
	physIfMu.Lock()
	if physCached.v4Index > 0 && time.Since(physIfCachedAt) < physIfCacheTTL {
		ad := physCached
		physIfMu.Unlock()
		return ad, nil
	}
	physIfMu.Unlock()

	ad, err := findWindowsPhysicalAdapter()
	if err != nil {
		return winPhysicalAdapter{}, err
	}

	physIfMu.Lock()
	physCached = ad
	physIfCachedAt = time.Now()
	physIfMu.Unlock()
	return ad, nil
}

// DialPhysicalBypass dials addr over TCP bound directly to the default non-TUN physical
// adapter using Windows IP_UNICAST_IF (big-endian for IPv4) / IPV6_UNICAST_IF (host order for IPv6).
func DialPhysicalBypass(ctx context.Context, addr string) (net.Conn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	host, _, err := net.SplitHostPort(addr)
	if err == nil && isLoopbackHost(host) {
		return nil, errors.New("物理网卡旁路不支持回环地址")
	}

	ad, err := getWindowsPhysicalAdapter()
	if err != nil {
		return nil, err
	}

	d := net.Dialer{
		Timeout: 5 * time.Second,
		Control: func(network, _ string, c syscall.RawConn) error {
			var sockErr error
			ctrlErr := c.Control(func(fd uintptr) {
				if strings.HasPrefix(network, "tcp6") || strings.HasPrefix(network, "udp6") {
					idx := ad.v6Index
					if idx == 0 {
						idx = ad.v4Index
					}
					// IPV6_UNICAST_IF takes host byte order.
					sockErr = windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IPV6, windowsIPv6UnicastIF, int(idx))
				} else {
					// IP_UNICAST_IF for IPv4 MUST be in network byte order (big-endian).
					netOrder := encodeWindowsIPv4UnicastIF(ad.v4Index)
					sockErr = windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IP, windowsIPUnicastIF, int(netOrder))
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

func findWindowsPhysicalAdapter() (winPhysicalAdapter, error) {
	adapters, err := listWindowsPhysicalAdapters()
	if err != nil || len(adapters) == 0 {
		if err != nil {
			return winPhysicalAdapter{}, fmt.Errorf("未找到可用的物理网络接口: %w", err)
		}
		return winPhysicalAdapter{}, errors.New("未找到可用的非 TUN 物理网络接口")
	}

	byIdx := make(map[uint32]winPhysicalAdapter, len(adapters))
	for _, ad := range adapters {
		byIdx[ad.v4Index] = ad
	}

	// Prefer the lowest-metric 0.0.0.0/0 route whose interface is a real physical adapter.
	if rows, err := queryWindowsIPv4Routes(); err == nil {
		var best winPhysicalAdapter
		bestMetric := ^uint32(0)
		found := false
		for _, row := range rows {
			if row.ForwardDest != 0 || row.ForwardMask != 0 {
				continue
			}
			ad, ok := byIdx[row.ForwardIfIndex]
			if !ok {
				continue
			}
			if !found || row.ForwardMetric1 < bestMetric {
				best = ad
				bestMetric = row.ForwardMetric1
				found = true
			}
		}
		if found {
			return best, nil
		}
	}

	// Fallback: prefer Ethernet or Wi-Fi adapter.
	for _, ad := range adapters {
		if ad.ifType == winIfTypeEthernet || ad.ifType == winIfTypeIEEE80211 {
			return ad, nil
		}
	}
	return adapters[0], nil
}

func listWindowsPhysicalAdapters() ([]winPhysicalAdapter, error) {
	var size uint32 = 16384
	for attempt := 0; attempt < 3; attempt++ {
		buf := make([]byte, size)
		aa := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0]))
		err := windows.GetAdaptersAddresses(windows.AF_UNSPEC, windows.GAA_FLAG_INCLUDE_PREFIX, 0, aa, &size)
		if errors.Is(err, windows.ERROR_BUFFER_OVERFLOW) {
			continue
		}
		if err != nil {
			return nil, err
		}

		var out []winPhysicalAdapter
		for cur := aa; cur != nil; cur = cur.Next {
			if cur.OperStatus != windows.IfOperStatusUp || cur.IfIndex == 0 {
				continue
			}
			friendly := windows.UTF16PtrToString(cur.FriendlyName)
			desc := windows.UTF16PtrToString(cur.Description)
			if isWindowsVirtualOrTunAdapter(friendly, desc, cur.IfType) {
				continue
			}
			if !winAdapterHasRoutableIP(cur) {
				continue
			}
			out = append(out, winPhysicalAdapter{
				name:    friendly,
				v4Index: cur.IfIndex,
				v6Index: cur.Ipv6IfIndex,
				ifType:  cur.IfType,
			})
		}
		return out, nil
	}
	return nil, errors.New("枚举 Windows 网络适配器缓冲区溢出")
}

func winAdapterHasRoutableIP(aa *windows.IpAdapterAddresses) bool {
	for ua := aa.FirstUnicastAddress; ua != nil; ua = ua.Next {
		ip := ua.Address.IP()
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

func isWindowsVirtualOrTunAdapter(friendly, desc string, ifType uint32) bool {
	if ifType == winIfTypeLoopback || ifType == winIfTypeTunnel || ifType == winIfTypePropVirtual {
		return true
	}
	combined := strings.ToLower(friendly + " " + desc)
	for _, kw := range []string{
		"wintun", "sing-tun", "mihomo", "clash", "flclash", "hiddify",
		"v2ray", "nekoray", "nekobox", "shadowrocket", "surge",
		"wireguard", "tailscale", "cloudflare warp", "warp",
		"tap-windows", "openvpn", "zerotier", "hyper-v",
		"virtualbox", "vmware", "npcap", "loopback", "meta", " tun", "tun ",
	} {
		if strings.Contains(combined, kw) {
			return true
		}
	}
	return false
}

func queryWindowsIPv4Routes() ([]mibIPForwardRow, error) {
	var size uint32
	r1, _, _ := procGetIpForwardTable.Call(0, uintptr(unsafe.Pointer(&size)), 0)
	if r1 != uintptr(windows.ERROR_INSUFFICIENT_BUFFER) && r1 != 0 {
		return nil, syscall.Errno(r1)
	}
	if size < 4 {
		return nil, errors.New("路由表为空")
	}

	buf := make([]byte, size)
	r1, _, _ = procGetIpForwardTable.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0)
	if r1 != 0 {
		return nil, syscall.Errno(r1)
	}

	numEntries := *(*uint32)(unsafe.Pointer(&buf[0]))
	rowSize := unsafe.Sizeof(mibIPForwardRow{})
	if int(numEntries) == 0 || uintptr(len(buf)) < 4+uintptr(numEntries)*rowSize {
		return nil, nil
	}

	rows := unsafe.Slice((*mibIPForwardRow)(unsafe.Pointer(&buf[4])), int(numEntries))
	out := make([]mibIPForwardRow, len(rows))
	copy(out, rows)
	return out, nil
}
