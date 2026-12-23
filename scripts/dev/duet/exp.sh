O=$PWD/out; mkdir -p $O; cd scripts/dev/duet; exec > >(tee $O/exp.log) 2>&1
W=$RUNNER_TEMP/w; mkdir -p $W
printf 'function FindProxyForURL(url, host) { return "PROXY 127.0.0.1:17001"; }' > $W/one.pac
printf 'function FindProxyForURL(url, host) { if (dnsDomainIs(host, "claude.ai") || shExpMatch(host, "*.claude.ai")) return "SOCKS5 127.0.0.1:17003; PROXY 127.0.0.1:17001; DIRECT"; return "DIRECT"; }' > $W/list.pac
printf 'function FindProxyForURL(url, host) { return "PROXY 127.0.0.1:17999; DIRECT"; }' > $W/dead.pac
printf 'function FindProxyForURL(url, host) { return "DIRECT"; }' > $W/direct.pac
printf 'function FindProxyForURL(url, host) { while (true) {} }' > $W/loop.pac
printf 'this is no script {' > $W/broken.pac
python3 -u proxies.py $W > $W/proxies.log 2>&1 &
swiftc -O ask.swift -o $W/ask 2>&1 | grep -v warning | head -5
sleep 2; cat $W/proxies.log
GW=$(route -n get default | awk "/gateway:/{print \$2}"); echo $GW > $W/gw
IF=$(route -n get default | awk '/interface:/{print $2}'); SVC=$(networksetup -listnetworkserviceorder | grep -B1 "Device: $IF)" | head -1 | sed 's/^([0-9*]*) //'); echo "interface $IF, service [$SVC]"
ns() { sudo networksetup "$@"; }
clear_all() { ns -setwebproxystate "$SVC" off; ns -setsecurewebproxystate "$SVC" off; ns -setsocksfirewallproxystate "$SVC" off; ns -setautoproxystate "$SVC" off; }
try() { # what
  sleep 1.5; echo "=== $1"; scutil --proxy | grep -v -E 'dictionary|^}|FTP|Exceptions|: \*|: 169|[0-9] : ' | tr -s ' ' | tr '\n' ';'; echo
  : > $W/mark; n=$(wc -l < $W/proxies.log); $W/ask https://claude.ai/cdn-cgi/trace; tail -n +$((n+1)) $W/proxies.log | sort | uniq -c | sed 's/^/  asked: /'
}
clear_all; try "nothing set"
ns -setwebproxy "$SVC" 127.0.0.1 17001; try "HTTP only"
clear_all; ns -setsecurewebproxy "$SVC" 127.0.0.1 17002; try "HTTPS only"
clear_all; ns -setsocksfirewallproxy "$SVC" 127.0.0.1 17003; try "SOCKS only"
ns -setsecurewebproxy "$SVC" 127.0.0.1 17002; try "HTTPS and SOCKS"
ns -setsecurewebproxy "$SVC" 127.0.0.1 17998; try "HTTPS closed port, SOCKS good"
clear_all; ns -setsecurewebproxy "$SVC" 127.0.0.1 17998; try "HTTPS closed port only"
clear_all; ns -setautoproxyurl "$SVC" http://127.0.0.1:17004/one.pac; try "PAC: one proxy"
ns -setautoproxyurl "$SVC" http://127.0.0.1:17004/list.pac; try "PAC: a list for claude.ai"
ns -setautoproxyurl "$SVC" http://127.0.0.1:17004/dead.pac; try "PAC: closed port, then DIRECT"
ns -setautoproxyurl "$SVC" http://127.0.0.1:17004/direct.pac; try "PAC: DIRECT"
ns -setautoproxyurl "$SVC" http://127.0.0.1:17004/broken.pac; try "PAC: broken"
ns -setautoproxyurl "$SVC" http://127.0.0.1:17995/none.pac; try "PAC: cannot be loaded"
ns -setautoproxyurl "$SVC" http://127.0.0.1:17004/one.pac; ns -setsecurewebproxy "$SVC" 127.0.0.1 17002; try "PAC and HTTPS"
clear_all; ns -setsecurewebproxy "$SVC" 127.0.0.1 17002; ns -setproxybypassdomains "$SVC" "*.claude.ai" "claude.ai"; try "HTTPS with claude.ai as an exception"; ns -setproxybypassdomains "$SVC" "*.local" "169.254/16"
clear_all
echo "=== what the PAC files say, by osascript"
for f in one list dead direct broken loop; do echo "$f:"; ( time ( osascript -l JavaScript pac.js https://claude.ai/ < $W/$f.pac & p=$!; ( sleep 8; kill $p 2>/dev/null && echo "  killed after 8 s" ) & k=$!; wait $p; echo "  exit $?"; kill $k 2>/dev/null ) ) 2>&1 | grep -v -E 'user|sys|^$' | cut -c1-400; done
echo "=== routes"; route -n get 1.1.1.1; echo "exit $?"; route -n get 203.0.113.1 | head -4; netstat -rn -f inet | head -8
echo "=== without a network"; for i in $(ifconfig -l | tr ' ' '\n' | grep -E '^en'); do :; done
sudo route -n delete default; route -n get 1.1.1.1; echo "exit $?"; scutil --proxy | head -5; sudo route -n add default $(cat $W/gw 2>/dev/null) 2>&1 | tail -1
