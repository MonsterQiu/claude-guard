# usage: exp2.sh <part>
O=$PWD/out; mkdir -p $O; cd scripts/dev/duet; exec > >(tee $O/$1.log) 2>&1
sw_vers | tr '\n' ' '; echo
W=$RUNNER_TEMP/w; mkdir -p $W; echo good > $W/mode
swiftc -O ask3.swift -o $W/ask 2>&1 | grep -E 'error' | head -5
claude() { printf 'function FindProxyForURL(url, host) { if (host == "claude.ai" || dnsDomainIs(host, ".claude.ai")) return "%s"; return "DIRECT"; }' "$2" > $W/$1.pac; }
claude a "PROXY 127.0.0.1:17001"; claude gw "PROXY 127.0.0.1:17020"
IF=$(route -n get default | awk '/interface:/{print $2}'); SVC=$(networksetup -listnetworkserviceorder | grep -B1 "Device: $IF)" | head -1 | sed 's/^([0-9*]*) //')
ns() { networksetup "$@"; }
clear_all() { ns -setwebproxystate "$SVC" off; ns -setsecurewebproxystate "$SVC" off; ns -setsocksfirewallproxystate "$SVC" off; ns -setautoproxystate "$SVC" off; }
now() { perl -MTime::HiRes=time -e 'printf "%.3f\n", time'; }
T='https://claude.ai/cdn-cgi/trace'
case $1 in
rights)
  for r in system.services.systemconfiguration.network system.preferences.network system.preferences; do echo "== $r"; security authorizationdb read $r 2>&1 | plutil -convert json -r -o - - 2>/dev/null | head -40; done
  sudo sysadminctl -addUser std -password 'Std-pass-1' 2>&1 | tail -1; id std
  for a in "-setautoproxyurl|$SVC|http://127.0.0.1:17004/a.pac" "-setautoproxystate|$SVC|off" "-getautoproxyurl|$SVC"; do ( IFS='|'; set -- $a; t=$(now); sudo -u std perl -e 'alarm 25; exec @ARGV' /usr/sbin/networksetup "$@"; echo "a standard user, $1: exit $? after $(perl -e "print $(now)-$t") s" ); done
  networksetup -setautoproxyurl "No such service" http://127.0.0.1:17004/a.pac; echo "wrong service: exit $?"
  networksetup -listallnetworkservices; echo; networksetup -getautoproxyurl "$SVC"; networksetup -getproxybypassdomains "$SVC"
  t=$(now); networksetup -setautoproxyurl "$SVC" http://127.0.0.1:17004/a.pac; echo "networksetup took $(perl -e "print $(now)-$t") s"
  echo "== loading the PAC file"
  python3 -u proxies5.py $W 17001,17004,17005 > $W/p.log 2>&1 & sleep 1
  B64=$(base64 < $W/a.pac | tr -d '\n'); echo > $W/none; n=0
  for u in http://127.0.0.1:17004/a.pac http://127.0.0.1:17005/a.pac http://127.0.0.1:17005/a.pac?2 http://localhost:17005/a.pac http://127.0.0.1:17099/a.pac "data:application/x-ns-proxy-autoconfig;base64,$B64" "file://$W/a.pac"; do
    clear_all; sleep 2; ns -setautoproxyurl "$SVC" "$u"; echo "=== ${u:0:60}"; $W/ask data $T; $W/ask data $T; tail -n +$((n+1)) $W/p.log | cut -c1-150; n=$(wc -l < $W/p.log); done ;;
mute)
  python3 -u proxies5.py $W 17001,17004,17020 > $W/p.log 2>&1 & sleep 1
  clear_all; ns -setautoproxyurl "$SVC" "http://127.0.0.1:17004/gw.pac"; sleep 1; $W/ask data $T; echo mute > $W/mode
  echo "=== the proxy never answers, 100 s"
  for k in "60 data $T" "100 data $T" "60 ws wss://claude.ai/api/ws/voice" "100 ws wss://claude.ai/api/ws/voice" "100 raw claude.ai"; do set -- $k; ( T=$1 $W/ask $2 $3 > $W/m-$1-$2.log 2>&1 ) & done
  sleep 125; for f in $W/m-*.log; do echo "$(basename $f): $(cat $f)"; done
  echo "=== a running program: good, from 5 s on mute, from 85 s on good"
  echo good > $W/mode; T=60 $W/ask burst $T 100 > $W/burst.log 2>&1 & sleep 5; echo mute > $W/mode; sleep 80; echo good > $W/mode; wait $!; cat $W/burst.log
  for h in 15 40; do echo hold$h > $W/mode; echo "=== the proxy answers after $h s"; T=60 $W/ask data $T; T=60 $W/ask ws wss://claude.ai/api/ws/voice; T=60 $W/ask raw claude.ai; done
  cut -c1-140 $W/p.log ;;
gone)
  python3 -u proxies5.py $W 17002 > $W/b.log 2>&1 &
  python3 -u proxies5.py $W 17004,17020 > $W/p.log 2>&1 & P=$!; sleep 1
  clear_all; ns -setautoproxyurl "$SVC" "http://127.0.0.1:17004/gw.pac"; sleep 1; $W/ask data $T
  ( $W/ask loop $T 40 > $W/loop.log 2>&1 ) & L=$!; sleep 4.5
  kill -9 $P; echo "at 4.5 s Furci is gone"; sleep 5; echo "a new program:"; $W/ask data $T
  ns -setsecurewebproxy "$SVC" 127.0.0.1 17002; echo "at about 10 s the user's own proxy is switched on"; sleep 6; echo "a new program:"; $W/ask data $T; $W/ask data https://www.apple.com/robots.txt
  ns -setsecurewebproxystate "$SVC" off; echo "at about 17 s it is switched off again"; sleep 4; $W/ask data $T
  python3 -u proxies5.py $W 17004,17020 > $W/p2.log 2>&1 & P=$!; echo "at about 21 s Furci is back, same address"; sleep 5; echo "a new program:"; $W/ask data $T
  ns -setautoproxyurl "$SVC" "http://127.0.0.1:17004/gw.pac?2"; echo "at about 27 s it sets another address"; sleep 5; echo "a new program:"; $W/ask data $T
  wait $L; cat $W/loop.log; echo "-- its logs"; cut -c1-140 $W/p2.log | head -20
  kill -9 $P; clear_all; sleep 1; ns -setautoproxyurl "$SVC" "http://127.0.0.1:17004/other.pac"; echo "=== an address that never worked, nothing else set"; $W/ask data $T; $W/ask data $T
  ns -setsecurewebproxy "$SVC" 127.0.0.1 17002; echo "=== the same, with the user's own proxy"; $W/ask data $T; $W/ask data $T; cut -c1-140 $W/b.log | tail -5
  python3 -u proxies5.py $W 17001,17004,17020 > $W/p3.log 2>&1 & sleep 1
  for m in good 502 mute; do echo $m > $W/mode; clear_all; ns -setsecurewebproxy "$SVC" 127.0.0.1 17002; ns -setautoproxyurl "$SVC" "http://127.0.0.1:17004/gw.pac?$m"; sleep 4; echo "=== PAC and the user's own proxy, the gateway is $m"; n=$(wc -l < $W/b.log); $W/ask data $T; $W/ask data https://www.apple.com/robots.txt; tail -n +$((n+1)) $W/b.log | cut -c1-120; done
  printf 'function FindProxyForURL(url, host) { if (host == "claude.ai") return "PROXY 127.0.0.1:17020"; return ""; }' > $W/empty.pac; echo good > $W/mode; ns -setautoproxyurl "$SVC" "http://127.0.0.1:17004/empty.pac"; sleep 4; echo "=== PAC that says nothing of other sites, and the user's own proxy"; n=$(wc -l < $W/b.log); $W/ask data $T; $W/ask data https://www.apple.com/robots.txt; tail -n +$((n+1)) $W/b.log | cut -c1-120
  ns -setproxybypassdomains "$SVC" claude.ai "*.local"; sleep 2; echo "=== and claude.ai in the list of exceptions"; $W/ask data $T; ns -setproxybypassdomains "$SVC" "*.local" ;;
esac
clear_all
