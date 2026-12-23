O=$PWD/out; mkdir -p $O; cd scripts/dev/duet; exec > >(tee $O/exp.log) 2>&1
W=$RUNNER_TEMP/w; mkdir -p $W
p() { printf 'function FindProxyForURL(url, host) { return "%s"; }' "$2" > $W/$1.pac; }
p closed "PROXY 127.0.0.1:17999"; p second "PROXY 127.0.0.1:17999; PROXY 127.0.0.1:17001"; p socks "SOCKS 127.0.0.1:17003"; p socks5 "SOCKS5 127.0.0.1:17003; DIRECT"
p https "HTTPS 127.0.0.1:17001; DIRECT"; p one "PROXY 127.0.0.1:17001"; p empty ""; printf 'this is no script {' > $W/broken.pac
python3 -c "
print('var list = {')
for i in range(12000): print('  \"site%d.example.com\": 1,' % i)
print('};\nfunction FindProxyForURL(url, host) { return list[host] || host == \"claude.ai\" ? \"PROXY 127.0.0.1:17001; DIRECT\" : \"DIRECT\"; }')" > $W/big.pac; ls -la $W/big.pac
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
pac() { ns -setautoproxyurl "$SVC" http://127.0.0.1:17004/$1.pac; }
clear_all
for f in closed second socks socks5 https empty big; do pac $f; try "PAC $f"; done
pac closed; ns -setsecurewebproxy "$SVC" 127.0.0.1 17002; try "PAC closed, and HTTPS set"
pac broken; try "PAC broken, and HTTPS set"
pac empty; try "PAC empty, and HTTPS set"
clear_all; ns -setsecurewebproxy "$SVC" 127.0.0.1 17002
for e in "*.claude.ai" "claude.ai" ".claude.ai" "ai" "*claude*" "*.ai" "*"; do ns -setproxybypassdomains "$SVC" "$e"; try "HTTPS, exception [$e]"; $W/ask https://sub.claude.ai/cdn-cgi/trace 2>&1 | grep says | sed 's/^/  for sub.claude.ai/'; done
clear_all; pac one; ns -setproxybypassdomains "$SVC" "claude.ai"; try "PAC one, exception [claude.ai]"
ns -setproxybypassdomains "$SVC" "*.local" "169.254/16"; clear_all
echo "=== what the PAC files say, by osascript"
for f in closed second socks socks5 https empty big; do echo "$f:"; ( time osascript -l JavaScript pac.js https://claude.ai/ < $W/$f.pac ) 2>&1 | grep -v -E 'user|sys|^$' | cut -c1-400; done
echo "=== in a sandbox, and with a proxy variable"; sandbox-exec -p '(version 1)(allow default)(deny network*)' osascript -l JavaScript pac.js https://claude.ai/ < $W/one.pac
