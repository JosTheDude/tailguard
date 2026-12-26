#!/bin/zsh
# Measures CPU and memory with Windscribe up, tailscaled running and the app open. Takes about a minute.
#   sudo scripts/idle.sh windscribe-profile.conf
# A separate process uninstalls everything after 100 seconds whatever happens to this script.
set -u
cd "$(dirname "$0")/.."
[[ $EUID == 0 && -n ${SUDO_UID:-} && -r ${1:-} ]] || { echo "run with sudo and a profile"; exit 2; }
[[ -e /Library/LaunchDaemons/io.github.josthedude.tailguardd.plist ]] && { echo "Tailguard is already installed; uninstall it first"; exit 2; }
M=$PWD/build/Tailguard.app/Contents/MacOS
nohup sh -c "sleep 100; '$M/tailguardd' uninstall" >/dev/null 2>&1 &
FAILSAFE=$!
rpc() { print -r -- "$1" | nc -U -w 20 /var/run/tailguard/tailguardd.sock }
# name, CPU seconds used so far, resident KB
usage() { ps axo time=,rss=,comm= | awk '/Tailguard\/tail|MacOS\/Tailguard$/{split($1,t,":"); n=split($0,p,"/"); print p[n], t[1]*60+t[2], $2}' | sort }
# KB through the Windscribe tunnel so far: encrypting traffic costs CPU, so a figure means little without it
traffic() { netstat -bnI utun8471 | awk 'NR==2{print int(($(NF-4)+$(NF-1))/1024)}' }

$M/tailguardd install --uid $SUDO_UID || { kill $FAILSAFE; $M/tailguardd uninstall; exit 1; }
sleep 1
rpc "$(jq -nc --rawfile c $1 '{op:"import",name:"idle",config:$c}')" >/dev/null
for key in privacy windscribe tailscale; do rpc "{\"op\":\"set\",\"key\":\"$key\",\"value\":true}" >/dev/null; done
launchctl asuser $SUDO_UID sudo -u "#$SUDO_UID" $M/Tailguard >/dev/null 2>&1 &
sleep 20
A=$(usage); T=$(traffic); sleep 30; B=$(usage); echo "tunnel traffic: $(( ($(traffic) - T) / 30 )) KB/s"
rpc '{"op":"refresh"}' | jq -rs 'map(.status // empty) | last | "windscribe up: \(.windscribeUp), tailscale: \(.tailscaleState), state: \(.state)"'
join <(print -r -- $A) <(print -r -- $B) | awk '{c=($4-$2)/30*100; m=$5/1024; C+=c; T+=m; printf "%-12s %5.2f%% CPU  %4.0f MB\n", $1, c, m} END{printf "%-12s %5.2f%% CPU  %4.0f MB\n", "total", C, T}'
pkill -U $SUDO_UID -f "$M/Tailguard\$"
rpc '{"op":"pause"}' >/dev/null
$M/tailguardd uninstall; kill $FAILSAFE
