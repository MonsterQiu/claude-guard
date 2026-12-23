# usage: exp3.sh <part>
O=$PWD/out; mkdir -p $O; cd scripts/dev/duet; exec > >(tee $O/$1.log) 2>&1
sw_vers | tr '\n' ' '; echo
W=$RUNNER_TEMP/w; mkdir -p $W; echo good > $W/mode
swiftc -O ask4.swift -o $W/ask 2>&1 | grep -E 'error' | head -5
printf 'function FindProxyForURL(url, host) { if (host == "claude.ai" || dnsDomainIs(host, ".claude.ai")) return "PROXY 127.0.0.1:17020"; return ""; }' > $W/gw.pac
IF=$(route -n get default | awk '/interface:/{print $2}'); SVC=$(networksetup -listnetworkserviceorder | grep -B1 "Device: $IF)" | head -1 | sed 's/^([0-9*]*) //')
ns() { networksetup "$@"; }
T='https://claude.ai/cdn-cgi/trace'
case $1 in
misc)
  networksetup -listnetworkserviceorder; networksetup -listallnetworkservices
  echo "=== an empty address"; ns -setautoproxyurl "$SVC" "http://127.0.0.1:17004/gw.pac"; for v in "" " "; do ns -setautoproxyurl "$SVC" "$v"; echo "exit $? for '$v'"; ns -getautoproxyurl "$SVC"; scutil --proxy | grep Auto; done
  ns -setautoproxystate "$SVC" off; ns -getautoproxyurl "$SVC"; scutil --proxy | grep Auto
  plutil -extract NetworkServices xml1 -o - /Library/Preferences/SystemConfiguration/preferences.plist | grep -A1 AutoConfig
  echo "=== a service with a Chinese name, and a disabled one"
  ns -renamenetworkservice "$SVC" "以太网 (办公室)"; ns -createnetworkservice "第二个" "$IF" 2>&1; ns -setnetworkserviceenabled "第二个" off
  env -i /usr/sbin/networksetup -listnetworkserviceorder | tee $W/order; env -i /usr/sbin/networksetup -setautoproxyurl "以太网 (办公室)" "http://127.0.0.1:17004/gw.pac"; echo "exit $?"; env -i /usr/sbin/networksetup -getautoproxyurl "以太网 (办公室)"; echo "exit $?"
  env -i /usr/sbin/networksetup -getautoproxyurl "第二个"; echo "exit $? for a disabled one"; env -i /usr/sbin/networksetup -setautoproxyurl "第二个" "http://127.0.0.1:17004/gw.pac"; echo "exit $? for setting it"
  ns -removenetworkservice "第二个"; ns -renamenetworkservice "以太网 (办公室)" "$SVC"; ns -setautoproxystate "$SVC" off
  echo "=== what lsof and netstat see"
  python3 -u proxies6.py $W 17001,17004,17020 > $W/p.log 2>&1 & sleep 1
  for how in direct proxy; do
    [ $how = proxy ] && ns -setautoproxyurl "$SVC" "http://127.0.0.1:17004/gw.pac" && sleep 1
    $W/ask many $T 7 > $W/many.log 2>&1 & A=$!; $W/ask udp 1.1.1.1 7 > $W/udp.log 2>&1 & U=$!; sleep 4
    echo "--- $how"; for f in many udp; do cat $W/$f.log; done; echo "lsof, many:"; time lsof -nP -a -p $A -i; lsof -nP -a -p $A | grep -i -E 'nexus|channel|systm' | head -5; echo "lsof, udp:"; lsof -nP -a -p $U -i; lsof -nP -a -p $U | grep -i -E 'nexus|channel' | head -5
    netstat -anv 2>/dev/null | grep -E "[:. ]($A|$U)( |$)" | cut -c1-170 | head; nettop -P -L 1 -x -p $A -p $U 2>/dev/null | cut -c1-140 | head -5; nettop -L 1 -x -n -p $A -p $U -J state,interface 2>/dev/null | head -8; wait $A $U; done
  echo "=== a stopped program that is told to end"; perl -e 'sleep 100' & P=$!; sleep 0.5; kill -STOP $P; kill -TERM $P; sleep 0.3; ps -o pid,stat -p $P; kill -CONT $P; sleep 0.2; ps -o pid,stat -p $P ;;
cut)
  python3 -u proxies6.py $W 17001,17004,17020 > $W/p.log 2>&1 & sleep 1; n=0
  echo "=== a session that is there before the PAC file is"; $W/ask many $T 16 > $W/many.log 2>&1 & A=$!; sleep 4; ns -setautoproxyurl "$SVC" "http://127.0.0.1:17004/gw.pac"; echo "set at about 4 s"; wait $A; cat $W/many.log
  for m in cut1 cut2 cut3 cut4 okalert; do echo $m > $W/mode; echo "=== $m"; n=$(wc -l < $W/p.log); $W/ask many $T 1.5; $W/ask many https://claude.ai/api/x 1.5 POST; $W/ask ws wss://claude.ai/api/ws/voice; $W/ask raw claude.ai; tail -n +$((n+1)) $W/p.log | cut -c1-120; done
  echo "=== a session in use whose proxy begins to cut"; echo good > $W/mode; $W/ask many $T 12 > $W/many.log 2>&1 & A=$!; sleep 4; echo cut3 > $W/mode
  sleep 4; echo good > $W/mode; wait $A; cat $W/many.log ;;
esac
ns -setautoproxystate "$SVC" off
