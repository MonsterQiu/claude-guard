package platform

import (
	"net"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"furci/internal/core"
)

func TestDarwinProxiesCoverHTTPS(t *testing.T) {
	for out, want := range map[string]bool{
		"": false,
		"<dictionary> {\n  HTTPEnable : 1\n  HTTPPort : 7897\n  HTTPProxy : 127.0.0.1\n}":                                                                                                                           false,
		"<dictionary> {\n  HTTPEnable : 1\n  HTTPPort : 7897\n  HTTPSEnable : 1\n  HTTPSPort : 7897\n}":                                                                                                             true, // all on one port
		"<dictionary> {\n  HTTPSEnable : 0\n  SOCKSEnable : 1\n  SOCKSPort : 1080\n}":                                                                                                                               true,
		"<dictionary> {\n  ProxyAutoConfigEnable : 1\n  ProxyAutoConfigURLString : http://127.0.0.1:33331/commands/pac\n}":                                                                                          true,
		"<dictionary> {\n  HTTPSEnable : 0\n  SOCKSEnable : 0\n}":                                                                                                                                                   false,
		"<dictionary> {\n  HTTPSEnable : 0\n  SOCKSEnable : 0\n  __SCOPED__ : <dictionary> {\n    en0 : <dictionary> {\n      HTTPSEnable : 1\n      HTTPSPort : 7890\n      HTTPSProxy : 127.0.0.1\n    }\n  }\n}": false,
	} {
		if got := darwinProxiesCoverHTTPS(out); got != want {
			t.Errorf("%q: %v", out, got)
		}
	}
}

func TestParseDarwinScutilProxies(t *testing.T) {
	t.Run("mixed_same_port_dedupes_preferring_http", func(t *testing.T) {
		raw := `<dictionary> {
  ExceptionsList : <array> {
    0 : 127.0.0.1
    1 : localhost
  }
  FTPPassive : 1
  HTTPEnable : 1
  HTTPPort : 7897
  HTTPProxy : 127.0.0.1
  HTTPSEnable : 1
  HTTPSPort : 7897
  HTTPSProxy : 127.0.0.1
  SOCKSEnable : 1
  SOCKSPort : 7897
  SOCKSProxy : 127.0.0.1
}`
		got := parseDarwinScutilProxies(raw)
		want := []OSProxyCandidate{{Host: "127.0.0.1", Port: 7897, Scheme: "http"}}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("got %+v, want %+v", got, want)
		}
		if p := firstLoopbackProxyPort(got); p != 7897 {
			t.Fatalf("firstLoopbackProxyPort = %d, want 7897", p)
		}
	})

	t.Run("split_http_and_socks_orders_http_before_socks", func(t *testing.T) {
		raw := `<dictionary> {
  SOCKSEnable : 1
  SOCKSPort : 6153
  SOCKSProxy : 127.0.0.1
  HTTPEnable : 1
  HTTPPort : 6152
  HTTPProxy : 127.0.0.1
  HTTPSEnable : 1
  HTTPSPort : 6152
  HTTPSProxy : 127.0.0.1
}`
		got := parseDarwinScutilProxies(raw)
		want := []OSProxyCandidate{
			{Host: "127.0.0.1", Port: 6152, Scheme: "http"},
			{Host: "127.0.0.1", Port: 6153, Scheme: "socks5"},
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("got %+v, want %+v", got, want)
		}
	})

	t.Run("pure_socks_only", func(t *testing.T) {
		raw := `<dictionary> {
  HTTPEnable : 0
  HTTPPort : 7890
  HTTPProxy : 127.0.0.1
  HTTPSEnable : 0
  SOCKSEnable : 1
  SOCKSPort : 10808
  SOCKSProxy : 127.0.0.1
}`
		got := parseDarwinScutilProxies(raw)
		want := []OSProxyCandidate{{Host: "127.0.0.1", Port: 10808, Scheme: "socks5"}}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("got %+v, want %+v", got, want)
		}
		if p := firstLoopbackProxyPort(got); p != 10808 {
			t.Fatalf("firstLoopbackProxyPort = %d, want 10808", p)
		}
	})

	t.Run("preserves_corporate_non_loopback_hosts", func(t *testing.T) {
		raw := `<dictionary> {
  HTTPEnable : 1
  HTTPPort : 8080
  HTTPProxy : 10.20.30.40
  HTTPSEnable : 1
  HTTPSPort : 8443
  HTTPSProxy : proxy.corp.internal
  SOCKSEnable : 1
  SOCKSPort : 1080
  SOCKSProxy : 192.168.10.5
}`
		got := parseDarwinScutilProxies(raw)
		want := []OSProxyCandidate{
			{Host: "10.20.30.40", Port: 8080, Scheme: "http"},
			{Host: "proxy.corp.internal", Port: 8443, Scheme: "https"},
			{Host: "192.168.10.5", Port: 1080, Scheme: "socks5"},
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("got %+v, want %+v", got, want)
		}
		if p := firstLoopbackProxyPort(got); p != 0 {
			t.Fatalf("firstLoopbackProxyPort for remote corporate proxies = %d, want 0", p)
		}
	})

	t.Run("ipv6_loopback_and_guard_relay_port_exclusion", func(t *testing.T) {
		raw := `<dictionary> {
  HTTPEnable : 1
  HTTPPort : 17890
  HTTPProxy : 127.0.0.1
  HTTPSEnable : 1
  HTTPSPort : 7890
  HTTPSProxy : ::1
}`
		got := parseDarwinScutilProxies(raw)
		want := []OSProxyCandidate{{Host: "::1", Port: 7890, Scheme: "https"}}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("got %+v, want %+v", got, want)
		}
		if !got[0].IsLoopback() || firstLoopbackProxyPort(got) != 7890 {
			t.Fatalf("expected ::1 to be recognized as loopback on port 7890: %+v", got)
		}
	})

	t.Run("scoped_sub_block_never_overwrites_global_proxy_settings", func(t *testing.T) {
		raw := `<dictionary> {
  HTTPEnable : 1
  HTTPPort : 7890
  HTTPProxy : 127.0.0.1
  HTTPSEnable : 1
  HTTPSPort : 7890
  HTTPSProxy : 127.0.0.1
  __SCOPED__ : <dictionary> {
    en0 : <dictionary> {
      HTTPEnable : 0
      HTTPPort : 9999
      HTTPProxy : 192.0.2.99
      HTTPSEnable : 0
      HTTPSPort : 9999
      HTTPSProxy : 192.0.2.99
      SOCKSEnable : 1
      SOCKSPort : 9998
      SOCKSProxy : 192.0.2.98
    }
  }
}`
		got := parseDarwinScutilProxies(raw)
		want := []OSProxyCandidate{{Host: "127.0.0.1", Port: 7890, Scheme: "http"}}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("P1-8 regression: __SCOPED__ overwrote global proxies: got %+v, want %+v", got, want)
		}
	})
}

func TestParseWindowsProxyServer(t *testing.T) {
	tests := []struct {
		name         string
		raw          string
		want         []OSProxyCandidate
		wantLoopPort int
	}{
		{
			name:         "plain_host_port",
			raw:          "127.0.0.1:7890",
			want:         []OSProxyCandidate{{Host: "127.0.0.1", Port: 7890, Scheme: "http"}},
			wantLoopPort: 7890,
		},
		{
			name:         "plain_http_scheme_with_trailing_slash",
			raw:          " http://127.0.0.1:7897/ ",
			want:         []OSProxyCandidate{{Host: "127.0.0.1", Port: 7897, Scheme: "http"}},
			wantLoopPort: 7897,
		},
		{
			name:         "plain_socks5_scheme",
			raw:          "socks5://127.0.0.1:10808",
			want:         []OSProxyCandidate{{Host: "127.0.0.1", Port: 10808, Scheme: "socks5"}},
			wantLoopPort: 10808,
		},
		{
			name:         "plain_socks5h_scheme",
			raw:          "socks5h://127.0.0.1:10808",
			want:         []OSProxyCandidate{{Host: "127.0.0.1", Port: 10808, Scheme: "socks5"}},
			wantLoopPort: 10808,
		},
		{
			name: "multi_protocol_orders_http_before_socks",
			raw:  "socks=127.0.0.1:10808;http=127.0.0.1:10809;https=127.0.0.1:10809",
			want: []OSProxyCandidate{
				{Host: "127.0.0.1", Port: 10809, Scheme: "http"},
				{Host: "127.0.0.1", Port: 10808, Scheme: "socks5"},
			},
			wantLoopPort: 10809,
		},
		{
			name: "multi_protocol_strips_inner_schemes_and_preserves_corp_hosts",
			raw:  "ftp=127.0.0.1:2121;socks=socks5://127.0.0.1:10808;https=https://10.1.2.3:8443;http=http://10.1.2.3:8080",
			want: []OSProxyCandidate{
				{Host: "10.1.2.3", Port: 8080, Scheme: "http"},
				{Host: "10.1.2.3", Port: 8443, Scheme: "https"},
				{Host: "127.0.0.1", Port: 10808, Scheme: "socks5"},
			},
			wantLoopPort: 10808,
		},
		{
			name:         "remote_corporate_only_preserved_no_loopback_port",
			raw:          "10.8.8.8:3128",
			want:         []OSProxyCandidate{{Host: "10.8.8.8", Port: 3128, Scheme: "http"}},
			wantLoopPort: 0,
		},
		{
			name: "ipv6_loopback_and_skips_guard_relay_port",
			raw:  "http=127.0.0.1:17890;https=[::1]:7897;socks=[::1]:7898",
			want: []OSProxyCandidate{
				{Host: "::1", Port: 7897, Scheme: "https"},
				{Host: "::1", Port: 7898, Scheme: "socks5"},
			},
			wantLoopPort: 7897,
		},
		{
			name:         "empty_or_invalid",
			raw:          "ftp=127.0.0.1:21;broken;:7890",
			want:         nil,
			wantLoopPort: 0,
		},
		{
			name: "whitespace_delimited_wininet_entries",
			raw:  "http=127.0.0.1:7890 https=127.0.0.1:7890\tsocks=127.0.0.1:7891",
			want: []OSProxyCandidate{
				{Host: "127.0.0.1", Port: 7890, Scheme: "http"},
				{Host: "127.0.0.1", Port: 7891, Scheme: "socks5"},
			},
			wantLoopPort: 7890,
		},
		{
			name: "equals_sign_in_credentials_not_misparsed_as_scheme",
			raw:  "http://user:pa=ss@127.0.0.1:7890;socks=socks5://u:a=b@127.0.0.1:7891;unknown=127.0.0.1:9999",
			want: []OSProxyCandidate{
				{Host: "127.0.0.1", Port: 7890, Scheme: "http"},
				{Host: "127.0.0.1", Port: 7891, Scheme: "socks5"},
			},
			wantLoopPort: 7890,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := parseWindowsProxyServer(tc.raw)
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("parseWindowsProxyServer(%q) = %+v, want %+v", tc.raw, got, tc.want)
			}
			if lp := firstLoopbackProxyPort(got); lp != tc.wantLoopPort {
				t.Fatalf("firstLoopbackProxyPort = %d, want %d", lp, tc.wantLoopPort)
			}
		})
	}
}

func TestMatchProxyAppName(t *testing.T) {
	tests := []struct {
		name  string
		procs []string
		port  int
		want  string
	}{
		{"shadowrocket_macos", []string{"launchd", "Shadowrocket", "WindowServer"}, 7890, "Shadowrocket"},
		{"shadowrocket_truncated_comm", []string{"ShadowrocketHelp"}, 7890, "Shadowrocket"},
		{"clash_verge_over_mihomo_core", []string{"mihomo", "clash-verge", "verge-mihomo"}, 7897, "Clash Verge"},
		{"clash_verge_service_truncated", []string{"clash-verge-serv"}, 7897, "Clash Verge"},
		{"standalone_mihomo", []string{"systemd", "mihomo"}, 7890, "Mihomo"},
		{"clash_meta_core", []string{"clash-meta.exe"}, 7890, "Mihomo"},
		{"flclash_over_core", []string{"FlClashCore.exe", "FlClash.exe"}, 7890, "FlClash"},
		{"stash_exact", []string{"Stash"}, 7890, "Stash"},
		{"surge_helper", []string{"Surge Helper"}, 6152, "Surge"},
		{"v2rayn_over_singbox", []string{"sing-box.exe", "v2rayN.exe", "xray.exe"}, 10809, "v2rayN"},
		{"standalone_singbox", []string{"sing-box"}, 2080, "Sing-box"},
		{"hiddify_over_singbox", []string{"sing-box.exe", "Hiddify.exe", "HiddifyCli.exe"}, 12334, "Hiddify"},
		{"nekobox_over_singbox", []string{"sing-box.exe", "nekobox.exe", "nekobox_core.exe"}, 2080, "NekoBox"},
		{"nekoray", []string{"nekoray.exe"}, 2081, "NekoRay"},
		{"v2box", []string{"V2Box"}, 7890, "V2Box"},
		{"shadowsocksx_ng", []string{"ShadowsocksX-NG"}, 1087, "ShadowsocksX-NG"},
		{"tiebreak_surge_vs_shadowrocket_by_port_6152", []string{"Shadowrocket", "Surge"}, 6152, "Surge"},
		{"tiebreak_surge_vs_shadowrocket_by_port_7890", []string{"Surge", "Shadowrocket"}, 7890, "Shadowrocket"},
		{"tiebreak_clash_verge_vs_v2rayn_by_port_10809", []string{"clash-verge.exe", "v2rayN.exe"}, 10809, "v2rayN"},
		{"tiebreak_clash_verge_vs_v2rayn_by_port_7897", []string{"v2rayN.exe", "clash-verge.exe"}, 7897, "Clash Verge"},
		{"windows_full_path_stripped", []string{`C:\Program Files\Hiddify\Hiddify.exe`}, 12334, "Hiddify"},
		{"no_false_positives", []string{"git-stash", "mustache", "surgery", "insurgent", "Claude", "node"}, 7890, ""},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := matchProxyAppNameFromProcessNames(tc.procs, tc.port); got != tc.want {
				t.Fatalf("matchProxyAppNameFromProcessNames(%v, %d) = %q, want %q", tc.procs, tc.port, got, tc.want)
			}
		})
	}
}

func TestDarwinRouteFilter(t *testing.T) {
	relevant := []struct {
		name string
		line string
	}{
		{"add_default_route", "RTM_ADD: Add Route: len 200, flags:<UP,GATEWAY,DONE,STATIC> default 192.168.1.1 en0"},
		{"delete_default_utun", "RTM_DELETE: Delete Route: len 200, flags:<UP,GATEWAY,DONE> default 198.18.0.1 utun4"},
		{"change_utun", "RTM_CHANGE: Change Metrics or Route: len 200, utun3 198.18.0.1"},
		{"newaddr_en0", "RTM_NEWADDR: address being added to iface: en0:aa.bb.cc 192.168.1.10"},
		{"deladdr_ipsec", "RTM_DELADDR: address being removed from iface: ipsec0 10.0.0.2"},
		{"add_ppp_bridge", "RTM_ADD: Add Route: ppp0 bridge0"},
		{"ifinfo_up", "RTM_IFINFO: iface status change: len 184, if# 14, flags:<UP,POINTTOPOINT,RUNNING,MULTICAST>"},
		{"ifinfo_down", "RTM_IFINFO: iface status change: len 184, if# 6, flags:<BROADCAST,SIMPLEX,MULTICAST>"},
		{
			"multiline_default_utun_block",
			"got message of size 200 on Sun Dec  6 16:00:00 2026\n" +
				"RTM_ADD: Add Route: len 200, pid: 1234, seq 1, errno 0, flags:<UP,GATEWAY,DONE,STATIC>\n" +
				"locks:  inits:\n" +
				"sockaddrs: <DST,GATEWAY,NETMASK,IFP>\n" +
				" default 198.18.0.1 default utun4",
		},
		{
			"authentic_tun_cloning_default_route",
			"got message of size 192 on Sun Dec  6 16:00:02 2026\n" +
				"RTM_ADD: Add Route: len 192, pid: 512, seq 1, errno 0, flags:<UP,DONE,CLONING,STATIC,GLOBAL>\n" +
				"locks:  inits:\n" +
				"sockaddrs: <DST,GATEWAY,NETMASK,IFP>\n" +
				" default utun6 default utun6",
		},
		{
			"authentic_en0_prcloning_ifscope_default_route",
			"got message of size 200 on Sun Dec  6 16:00:03 2026\n" +
				"RTM_ADD: Add Route: len 200, pid: 102, seq 42, errno 0, flags:<UP,GATEWAY,DONE,STATIC,PRCLONING,IFSCOPE,GLOBAL>\n" +
				"locks:  inits:\n" +
				"sockaddrs: <DST,GATEWAY,NETMASK,IFP>\n" +
				" default 192.168.1.1 default en0",
		},
		{
			"authentic_tun_split_default_0_0_0_0",
			"got message of size 192 on Sun Dec  6 16:00:04 2026\n" +
				"RTM_ADD: Add Route: len 192, pid: 512, seq 2, errno 0, flags:<UP,DONE,CLONING,STATIC>\n" +
				"locks:  inits:\n" +
				"sockaddrs: <DST,GATEWAY,NETMASK>\n" +
				" 0.0.0.0 198.18.0.1 128.0.0.0",
		},
		{
			"authentic_ipv6_default_with_fe80_gateway",
			"got message of size 232 on Sun Dec  6 16:00:05 2026\n" +
				"RTM_CHANGE: Change Metrics or Route: len 232, pid: 102, seq 43, errno 0, flags:<UP,GATEWAY,DONE,STATIC,PRCLONING,GLOBAL>\n" +
				"locks:  inits:\n" +
				"sockaddrs: <DST,GATEWAY,NETMASK,IFP>\n" +
				" default fe80::1%en0 :: en0",
		},
		{
			"lan_subnet_239_not_dropped_as_multicast",
			"RTM_ADD: Add Route: len 200, flags:<UP,GATEWAY,DONE,STATIC> default 192.168.239.1 en0",
		},
	}
	for _, tc := range relevant {
		t.Run("accept_"+tc.name, func(t *testing.T) {
			if !isRelevantDarwinRouteEvent(tc.line) {
				t.Fatalf("expected relevant=true for %q", tc.line)
			}
		})
	}

	noise := []struct {
		name string
		line string
	}{
		{"empty", "   "},
		{"header_only", "got message of size 200 on Sun Dec  6 16:00:00 2026"},
		{"locks_only", "locks:  inits:"},
		{"sockaddrs_only", "sockaddrs: <DST,GATEWAY,NETMASK>"},
		{"rtm_miss", "RTM_MISS: Lookup failed on this address: len 124, default en0"},
		{"arp_llinfo", "RTM_ADD: Add Route: len 160, flags:<UP,HOST,DONE,LLINFO,WASCLONED> 192.168.1.50 en0"},
		{"mdns_multicast", "RTM_ADD: Add Route: len 160, 224.0.0.251 en0"},
		{"ssdp_multicast", "RTM_ADD: Add Route: len 160, 239.255.255.250 en0"},
		{"ipv4_link_local", "RTM_NEWADDR: address being added to iface: 169.254.12.34 en0"},
		{"ipv6_link_local", "RTM_NEWADDR: address being added to iface: fe80::1%en0"},
		{"ipv6_multicast", "RTM_ADD: Add Route: ff02::fb en0"},
		{"len_word_not_en_iface", "RTM_ADD: Add Route: len 200, pid: 99, flags:<UP,HOST,DONE> 192.168.1.42"},
		{"ifinfo_loopback", "RTM_IFINFO: iface status change: len 184, if# 1, flags:<UP,LOOPBACK,RUNNING> lo0"},
		{
			"multiline_arp_block",
			"got message of size 160 on Sun Dec  6 16:00:01 2026\n" +
				"RTM_ADD: Add Route: len 160, pid: 0, flags:<UP,HOST,DONE,LLINFO,WASCLONED>\n" +
				"sockaddrs: <DST,GATEWAY,NETMASK,IFP>\n" +
				" 192.168.1.50 aa:bb:cc:dd:ee:ff en0",
		},
	}
	for _, tc := range noise {
		t.Run("drop_"+tc.name, func(t *testing.T) {
			if isRelevantDarwinRouteEvent(tc.line) {
				t.Fatalf("expected relevant=false for %q", tc.line)
			}
		})
	}
}

func TestTunClassificationAndNonProxyVPN(t *testing.T) {
	t.Run("darwin_non_proxy_vpn_filter", func(t *testing.T) {
		if !isDarwinNonProxyVPNIface("tailscale0", nil) {
			t.Fatal("expected tailscale0 to be classified as non-proxy VPN")
		}
		if !isDarwinNonProxyVPNIface("wg0", nil) {
			t.Fatal("expected wg0 to be classified as non-proxy VPN")
		}
		if !isDarwinNonProxyVPNIface("utun3", []net.IP{net.ParseIP("100.64.12.34")}) {
			t.Fatal("expected CGNAT-only 100.64.0.0/10 utun to be classified as non-proxy VPN")
		}
		if !isDarwinNonProxyVPNIface("utun3", []net.IP{net.ParseIP("fd7a:115c:a1e0::ab12")}) {
			t.Fatal("expected Tailscale IPv6 ULA utun to be classified as non-proxy VPN")
		}
		if isDarwinNonProxyVPNIface("utun4", []net.IP{net.ParseIP("198.18.0.1")}) {
			t.Fatal("expected 198.18.0.1 proxy TUN (Shadowrocket/Clash/Surge) NOT to be ignored")
		}
		if isDarwinNonProxyVPNIface("utun5", []net.IP{net.ParseIP("172.19.0.1")}) {
			t.Fatal("expected 172.19.0.1 Sing-box TUN NOT to be ignored")
		}
		if isDarwinNonProxyVPNIface("utun6", nil) {
			t.Fatal("expected unknown utun with no inspectable addrs NOT to be ignored")
		}
	})

	t.Run("windows_tun_classification", func(t *testing.T) {
		positives := [][2]string{
			{"FlClash", ""},
			{"Hiddify", ""},
			{"v2rayN", ""},
			{"nekoray-tun", ""},
			{"nekobox", ""},
			{"sing-tun", ""},
			{"Mihomo", "Wintun Userspace Tunnel"},
			{"Clash", "Wintun Userspace Tunnel"},
			{"Meta", ""},
			{"tun0", ""},
		}
		for _, p := range positives {
			if !looksLikeWindowsTun(p[0], p[1]) {
				t.Errorf("looksLikeWindowsTun(%q, %q) = false, want true", p[0], p[1])
			}
		}

		negatives := [][2]string{
			{"Tailscale", "Wintun Userspace Tunnel"},
			{"WireGuard Tunnel", "WireGuard Tunnel"},
			{"CloudflareWARP", "Cloudflare WARP"},
			{"OpenVPN TAP-Windows6", "TAP-Windows Adapter"},
			{"Teredo Tunneling Pseudo-Interface", ""},
			{"vEthernet (Default Switch)", "Hyper-V Virtual Ethernet Adapter"},
			{"Ethernet", "Intel(R) I225-V"},
			{"Fortune LAN", "Realtek PCIe GbE"},
		}
		for _, n := range negatives {
			if looksLikeWindowsTun(n[0], n[1]) {
				t.Errorf("looksLikeWindowsTun(%q, %q) = true, want false", n[0], n[1])
			}
		}
	})
}

func TestWindowsClaudePathDiscoveryAndWFPWeights(t *testing.T) {
	// Verify WFP FWP_UINT8 filter weight invariants (strictly 0..15 per critic #9).
	for name, w := range map[string]int{
		"wfpWeightSpecificRule":   wfpWeightSpecificRule,
		"wfpWeightLoopbackPermit": wfpWeightLoopbackPermit,
		"wfpWeightCatchAllBlock":  wfpWeightCatchAllBlock,
	} {
		if w < 0 || w > wfpWeightMaxValid || w > 15 {
			t.Fatalf("%s = %d, must be strictly within 0..15", name, w)
		}
	}
	if !(wfpWeightSpecificRule > wfpWeightLoopbackPermit && wfpWeightLoopbackPermit > wfpWeightCatchAllBlock) {
		t.Fatalf("WFP weights must satisfy specific(%d) > loopbackPermit(%d) > catchAllBlock(%d)",
			wfpWeightSpecificRule, wfpWeightLoopbackPermit, wfpWeightCatchAllBlock)
	}

	// Verify Squirrel/Velopack app-*/Claude.exe + current/Claude.exe + running image discovery.
	root := t.TempDir()
	localAppData := filepath.Join(root, "LocalAppData")
	progFiles := filepath.Join(root, "ProgramFiles")
	runningExtra := filepath.Join(root, "WindowsApps", "Claude_1.0_x64", "Claude.exe")
	nonAnthropic := filepath.Join(root, "Evil", "Claude.exe")

	files := []string{
		filepath.Join(localAppData, "AnthropicClaude", "Claude.exe"),
		filepath.Join(localAppData, "AnthropicClaude", "current", "Claude.exe"),
		filepath.Join(localAppData, "AnthropicClaude", "app-1.2.0", "Claude.exe"),
		filepath.Join(localAppData, "AnthropicClaude", "app-1.10.0", "Claude.exe"),
		filepath.Join(progFiles, "Claude", "Claude.exe"),
		runningExtra,
		nonAnthropic,
	}
	for _, f := range files {
		if err := os.MkdirAll(filepath.Dir(f), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f, []byte("stub"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	got := collectAnthropicClaudeDesktopCandidates(localAppData, progFiles, []string{
		runningExtra,
		nonAnthropic, // must be ignored (not an Anthropic Claude Desktop path)
		filepath.Join(localAppData, "AnthropicClaude", "app-1.10.0", "Claude.exe"), // duplicate
	})
	want := []string{
		filepath.Join(localAppData, "AnthropicClaude", "current", "Claude.exe"),
		filepath.Join(localAppData, "AnthropicClaude", "app-1.10.0", "Claude.exe"),
		filepath.Join(localAppData, "AnthropicClaude", "app-1.2.0", "Claude.exe"),
		filepath.Join(localAppData, "AnthropicClaude", "Claude.exe"),
		filepath.Join(progFiles, "Claude", "Claude.exe"),
		runningExtra,
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("collectAnthropicClaudeDesktopCandidates:\ngot:  %v\nwant: %v", got, want)
	}

	// Verify resolveLoopbackCLIProto never probes guard relay ports and defaults to HTTP.
	if p := resolveLoopbackCLIProto(core.RelayPortStart); p != core.ProtoHTTP {
		t.Fatalf("resolveLoopbackCLIProto(%d) = %q, want %q", core.RelayPortStart, p, core.ProtoHTTP)
	}
	if p := resolveLoopbackCLIProto(0); p != core.ProtoHTTP {
		t.Fatalf("resolveLoopbackCLIProto(0) = %q, want %q", p, core.ProtoHTTP)
	}
}
