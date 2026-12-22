# What does `open` wait for when it starts a browser on this Mac?
O=$PWD/out; mkdir -p $O; exec > >(tee $O/diag.log) 2>&1
t0=$SECONDS; say() { echo "[$((SECONDS-t0))s] $*"; }
shot() { screencapture -x $O/$1.png; }
sw_vers; sysctl -n hw.ncpu hw.memsize; launchctl managername; whoami
for a in "Google Chrome" "Microsoft Edge"; do
  app="/Applications/$a.app"; echo "== $a"
  defaults read "$app/Contents/Info" CFBundleShortVersionString; ls -ldeO@ "$app"; xattr -l "$app" | head -5; du -sh "$app" | cut -f1
  ( time spctl -a -vv -t exec "$app" ) 2>&1 | head -8
done
shot 0-before
say "TextEdit"; ( time open -a TextEdit ) 2>&1 | grep -E 'real|rror'; shot 1-textedit
one() { # app binary id
  app="/Applications/$1.app"; d=$RUNNER_TEMP/$3; mkdir -p "$d"
  say "== open -n -a $1"
  ( s=$SECONDS; open -n -a "$app" --args --user-data-dir="$d" --no-first-run --no-default-browser-check about:blank; echo "[$((SECONDS-t0))s] open of $1 ended with $? after $((SECONDS-s))s" ) &
  w=$!
  for i in $(seq 1 24); do
    sleep 5
    lock=$(readlink "$d/SingletonLock"); n=$(pgrep -f "user-data-dir=$d" | wc -l | tr -d ' ')
    say "lock=$lock processes=$n front=$(lsappinfo info -only name $(lsappinfo front) 2>/dev/null | tr -d '\n') open running=$(kill -0 $w 2>/dev/null && echo yes || echo no)"
    case $i in 2|6|12|24) shot "$3-$((i*5))s";; esac
    if ! kill -0 $w 2>/dev/null && [ -n "$lock" ]; then break; fi
  done
  shot "$3-end"
  ps -axo pid,ppid,stat,etime,command | grep -i -E 'open |syspolicyd|XProtect|CoreServicesUIAgent|Google Chrome|Microsoft Edge|tccd|ScreenSaver|loginwindow' | grep -v grep | cut -c1-200 | head -30
  sample $(pgrep -x open | head -1) 2 2>/dev/null | sed -n 1,60p > "$O/$3-sample.txt"
}
one "Google Chrome" "Google Chrome" chrome
log show --last 3m --style compact --predicate 'process == "syspolicyd" OR process == "open" OR process == "CoreServicesUIAgent" OR process == "launchservicesd" OR process == "coreservicesd" OR process == "XprotectService" OR process == "lsd"' 2>/dev/null | cut -c1-400 | tail -1500 > $O/system.log
wc -l $O/system.log
say "== the program itself, not by way of open"
d=$RUNNER_TEMP/direct; mkdir -p $d
( "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" --user-data-dir=$d --no-first-run --no-default-browser-check about:blank > $O/direct.log 2>&1 ) &
for i in $(seq 1 12); do sleep 5; say "lock=$(readlink $d/SingletonLock) processes=$(pgrep -f "user-data-dir=$d" | wc -l | tr -d ' ') front=$(lsappinfo info -only name $(lsappinfo front) 2>/dev/null | tr -d '\n')"; [ -n "$(readlink $d/SingletonLock)" ] && break; done
sleep 5; shot 5-direct
say "== open again, now that it has run"
one "Google Chrome" "Google Chrome" chrome2
one "Microsoft Edge" "Microsoft Edge" edge
pkill -f 'user-data-dir='; say end
