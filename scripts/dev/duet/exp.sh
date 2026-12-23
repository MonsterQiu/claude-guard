O=$PWD/out; mkdir -p $O; cd scripts/dev/duet; exec > >(tee $O/exp.log) 2>&1
sw_vers | tr '\n' ' '; echo; id -Gn | tr ' ' '\n' | grep -c '^admin$'
W=$RUNNER_TEMP/w; mkdir -p $W; echo good > $W/mode
claude() { printf 'function FindProxyForURL(url, host) { if (host == "claude.ai" || dnsDomainIs(host, ".claude.ai")) return "%s"; return "DIRECT"; }' "$2" > $W/$1.pac; }
claude a "PROXY 127.0.0.1:17001"; claude socks "SOCKS 127.0.0.1:17003"; claude socks5 "SOCKS5 127.0.0.1:17003"; claude gw "PROXY 127.0.0.1:17020"; claude change "PROXY 127.0.0.1:17001"
claude both "PROXY 127.0.0.1:17020; PROXY 127.0.0.1:17020"
python3 -u proxies4.py $W > $W/proxies.log 2>&1 &
swiftc -O ask2.swift -o $W/ask 2>&1 | grep -E 'error' | head -5
sleep 1; cat $W/proxies.log
IF=$(route -n get default | awk '/interface:/{print $2}'); SVC=$(networksetup -listnetworkserviceorder | grep -B1 "Device: $IF)" | head -1 | sed 's/^([0-9*]*) //'); echo "interface $IF, service [$SVC]"
echo "################ networksetup without sudo, as a member of admin"
for a in "-setautoproxyurl|$SVC|http://127.0.0.1:17004/a.pac" "-setautoproxystate|$SVC|off" "-setsecurewebproxy|$SVC|127.0.0.1|17002" "-setsecurewebproxystate|$SVC|off"; do ( IFS='|'; set -- $a; perl -e 'alarm 10; exec @ARGV' /usr/sbin/networksetup "$@"; echo "$1: exit $?" ); sleep 1; scutil --proxy | grep -E 'HTTPSEnable|AutoConfig' | tr -s ' ' | tr '\n' ';'; echo; done
ns() { sudo networksetup "$@"; }
clear_all() { ns -setwebproxystate "$SVC" off; ns -setsecurewebproxystate "$SVC" off; ns -setsocksfirewallproxystate "$SVC" off; ns -setautoproxystate "$SVC" off; }
pac() { ns -setautoproxyurl "$SVC" "http://127.0.0.1:17004/$1"; }
asked() { tail -n +$((n+1)) $W/proxies.log | grep -v -i 'apple\|icloud\|github\|aaplimg' | sort | uniq -c | sed 's/^/    asked:/'; n=$(wc -l < $W/proxies.log); }
n=$(wc -l < $W/proxies.log)
try() { sleep 1.5; echo "=== $1"; $W/ask data https://claude.ai/cdn-cgi/trace; asked; $W/ask ws wss://claude.ai/api/ws/voice; asked; $W/ask ws wss://ws.postman-echo.com/raw; asked; $W/ask raw claude.ai; asked; }
echo "################ requests, WebSockets and plain connections"
clear_all; try "nothing set"
ns -setsecurewebproxy "$SVC" 127.0.0.1 17002; try "HTTPS"
ns -setwebproxy "$SVC" 127.0.0.1 17001; try "HTTP and HTTPS"
ns -setsocksfirewallproxy "$SVC" 127.0.0.1 17003; try "HTTP, HTTPS and SOCKS"
clear_all; ns -setsocksfirewallproxy "$SVC" 127.0.0.1 17003; try "SOCKS"
clear_all; pac a.pac; try "PAC with PROXY for claude.ai"
pac socks.pac; try "PAC with SOCKS for claude.ai"
pac socks5.pac; try "PAC with SOCKS5 for claude.ai"
echo "################ a program that has just started, while the gateway blocks"
pac gw.pac; sleep 2
for m in good 403 502 503 close mute okclose okrst okread okalert okmute; do echo $m > $W/mode; echo "=== $m"; $W/ask data https://claude.ai/cdn-cgi/trace; $W/ask ws wss://claude.ai/api/ws/voice; asked; done
pac both.pac; sleep 2; for m in 502 okread; do echo $m > $W/mode; echo "=== PROXY twice: $m"; $W/ask data https://claude.ai/cdn-cgi/trace; asked; done
echo "################ a program that runs while the gateway starts to block, and stops to"
pac gw.pac; sleep 2
for m in 502 okread okalert; do echo good > $W/mode; $W/ask loop https://claude.ai/cdn-cgi/trace 16 > $W/loop.log 2>&1 & sleep 4; echo $m > $W/mode; sleep 6; echo good > $W/mode; wait $!; echo "=== good, from 4 s on $m, from 10 s on good"; cat $W/loop.log; asked; done
echo "################ the answers change"
echo good > $W/mode; pac change.pac; sleep 2; n=$(wc -l < $W/proxies.log)
$W/ask loop https://claude.ai/cdn-cgi/trace 24 > $W/loop.log 2>&1 & sleep 3; claude change "PROXY 127.0.0.1:17002"; echo "at 3 s the file changes"; asked; sleep 8; echo "at 11 s, before the address does:"; asked; pac "change.pac?2"; sleep 5; echo "at 16 s, after the address did:"; asked; clear_all; sleep 5; echo "at 21 s, after 5 s without:"; asked; wait $!; tail -22 $W/loop.log
clear_all; scutil --proxy | head -3
