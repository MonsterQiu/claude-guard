O=$PWD/out; mkdir -p $O; cd scripts/dev/duet; exec > >(tee $O/exp.log) 2>&1
W=$RUNNER_TEMP/w; mkdir -p $W
p() { printf 'function FindProxyForURL(url, host) { return "%s"; }' "$2" > $W/$1.pac; }
p one "PROXY 127.0.0.1:17001"; p refuses "PROXY 127.0.0.1:17005"; p refuses_direct "PROXY 127.0.0.1:17005; DIRECT"; p mute_direct "PROXY 127.0.0.1:17006; DIRECT"; p refuses_one "PROXY 127.0.0.1:17005; PROXY 127.0.0.1:17001"
python3 -u proxies3.py $W > $W/proxies.log 2>&1 &
swiftc -O ask.swift -o $W/ask 2>&1 | grep -v warning | head -5
sleep 1; cat $W/proxies.log
IF=$(route -n get default | awk '/interface:/{print $2}'); SVC=$(networksetup -listnetworkserviceorder | grep -B1 "Device: $IF)" | head -1 | sed 's/^([0-9*]*) //'); echo "interface $IF, service [$SVC]"
ns() { sudo networksetup "$@"; }
clear_all() { ns -setwebproxystate "$SVC" off; ns -setsecurewebproxystate "$SVC" off; ns -setsocksfirewallproxystate "$SVC" off; ns -setautoproxystate "$SVC" off; }
try() { # what
  sleep 1.5; echo "=== $1"; scutil --proxy | grep -v -E 'dictionary|^}|FTP|Exceptions|: \*|: 169|[0-9] : ' | tr -s ' ' | tr '\n' ';'; echo
  n=$(wc -l < $W/proxies.log); $W/ask https://claude.ai/cdn-cgi/trace; tail -n +$((n+1)) $W/proxies.log | sort | uniq -c | sed 's/^/  asked: /'
}
pac() { ns -setautoproxyurl "$SVC" "$1"; }
clear_all; ns -setsecurewebproxy "$SVC" 127.0.0.1 17005; try "HTTPS refuses"
ns -setsocksfirewallproxy "$SVC" 127.0.0.1 17003; try "HTTPS refuses, SOCKS good"
clear_all; ns -setsecurewebproxy "$SVC" 127.0.0.1 17006; ns -setsocksfirewallproxy "$SVC" 127.0.0.1 17003; try "HTTPS mute, SOCKS good"
clear_all
for f in refuses refuses_direct refuses_one mute_direct; do pac http://127.0.0.1:17004/$f.pac; try "PAC $f"; done
pac file://$W/one.pac; try "PAC from a file"
clear_all
echo "=== osascript with the script as an argument"
JS=$(cat pac2.js); for f in one refuses_direct; do ( time osascript -l JavaScript -e "$JS" https://claude.ai/ https://api.anthropic.com/ < $W/$f.pac ) 2>&1 | grep -v -E 'user|sys|^$' | cut -c1-600; done
echo "=== how long the looks take"; time scutil --proxy > /dev/null; time route -n get 1.1.1.1 > /dev/null; route -n get -inet6 2606:4700:4700::1111; echo "exit $?"
