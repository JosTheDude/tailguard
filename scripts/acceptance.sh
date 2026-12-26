#!/bin/zsh
# Live test of the real daemon, firewall, routes and DNS. Interrupts this Mac's network for up to two minutes.
#   sudo scripts/acceptance.sh [windscribe-profile.conf]
# A separate process uninstalls everything after 150 seconds whatever happens to this script.
set -u
cd "$(dirname "$0")/.."
[[ $EUID == 0 && -n ${SUDO_UID:-} ]] || { echo "run with sudo"; exit 2; }
[[ -e /Library/LaunchDaemons/io.github.josthedude.tailguardd.plist ]] && { echo "Tailguard is already installed; uninstall it first"; exit 2; }
if ifconfig | awk '/^utun/{u=1} /^[a-z]/&&!/^utun/{u=0} u&&/inet /{f=1} END{exit !f}'; then echo "turn off other VPNs first"; exit 2; fi
D=$PWD/build/Tailguard.app/Contents/MacOS/tailguardd
PROFILE=${1:-}
FAILED=0
nohup sh -c "sleep 150; '$D' uninstall" >/dev/null 2>&1 &
FAILSAFE=$!

rpc() { print -r -- "$1" | nc -U -w 20 /var/run/tailguard/tailguardd.sock }
field() { rpc '{"op":"refresh"}' | jq -rs "map(.status // empty) | last | .$1" }
until_field() { for _ in {1..${3:-40}}; do [[ $(field $1) == ${~2} ]] && return 0; sleep 0.5; done; return 1 }
check() { if eval "$2"; then echo "ok    $1"; else echo "FAIL  $1"; FAILED=1; fi }
egress() { sudo -u "#$SUDO_UID" curl -4 -sm ${1:-5} https://checkip.windscribe.com }
# Tailscale's own path: its group, bound to the physical interface
ts_path() { perl -e '$( = 847100; $) = "847100 847100"; exec @ARGV' curl -4 -sfm 5 --interface $IFACE -o /dev/null 'https://controlplane.tailscale.com/key?v=141' }
lookup() { sudo -u "#$SUDO_UID" dscacheutil -flushcache; sudo -u "#$SUDO_UID" curl -sm 4 -o /dev/null "https://$1" }
# Routes, resolvers and firewall anchors, without counters or per-host cache entries
snapshot() { netstat -rnf inet | awk '$1 !~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/ {print $1,$2,$4}' | sort; scutil --dns | grep nameserver | sort; pfctl -s rules 2>/dev/null; pfctl -a com.apple/250.Tailguard -s rules 2>/dev/null; pfctl -s info 2>/dev/null | grep -o 'Status: [A-Za-z]*' }

GW=$(netstat -rnf inet | awk '$1=="default" && $4 !~ /utun/ {print $2; exit}')
IFACE=$(netstat -rnf inet | awk '$1=="default" && $4 !~ /utun/ {print $4; exit}')
HOME_IP=$(egress); BEFORE=$(snapshot)
check "baseline has internet" '[[ -n $HOME_IP ]]'
$D install --uid $SUDO_UID || { kill $FAILSAFE; $D uninstall; exit 1; }
sleep 1
check "fresh install changes nothing" '[[ $(field state) == off && $(egress) == $HOME_IP ]]'
check "socket is private to the user" '[[ $(stat -f %Lp:%u /var/run/tailguard/tailguardd.sock) == 600:$SUDO_UID ]]'

echo "-- privacy mode, no tunnel"
rpc '{"op":"set","key":"privacy","value":true}' >/dev/null
check "reports blocked" '[[ $(field state) == blocked && $(field privacyActive) == true ]]'
check "public web is blocked" '[[ -z $(egress 3) ]]'
check "public ping is blocked" '! ping -c1 -t2 1.1.1.1 >/dev/null 2>&1'
check "router DNS is blocked" '! dig +time=2 +tries=1 @$GW example.com >/dev/null 2>&1'
check "root processes are blocked too" '! curl -4 -sm 3 https://checkip.windscribe.com >/dev/null'
check "LAN still works" 'ping -c1 -t2 $GW >/dev/null 2>&1'
rpc '{"op":"set","key":"lan","value":false}' >/dev/null
check "LAN can be blocked" '! ping -c1 -t2 $GW >/dev/null 2>&1'
rpc '{"op":"set","key":"lan","value":true}' >/dev/null
rpc '{"op":"set","key":"tailscale","value":true}' >/dev/null
check "tailscaled starts while blocked" 'until_field tailscaleState NeedsLogin'
rpc '{"op":"login"}' >/dev/null
check "tailscaled reaches its servers while blocked" 'until_field loginURL "https://login.tailscale.com/*"'

if [[ -n $PROFILE ]]; then
    echo "-- Windscribe"
    rpc "$(jq -nc --rawfile c $PROFILE '{op:"import",name:"acceptance",config:$c}')" >/dev/null
    rpc '{"op":"set","key":"windscribe","value":true}' >/dev/null
    check "handshake completes" 'until_field windscribeUp true'
    VPN_IP=$(egress 8)
    check "public web leaves through Windscribe" '[[ -n $VPN_IP && $VPN_IP != $HOME_IP ]]'
    check "system DNS works" 'lookup example.org'
    check "router DNS is still blocked" '! dig +time=2 +tries=1 @$GW example.com >/dev/null 2>&1'
    if netstat -rnf inet6 | grep -q '^default.* en'; then
        check "no IPv6 leak" '! sudo -u "#$SUDO_UID" curl -6 -sm 3 --interface en0 https://api6.ipify.org >/dev/null'
    else
        echo "skip  no IPv6 leak (this network has no IPv6)"
    fi
    check "Tailscale reaches its servers with Windscribe up" 'ts_path'
    launchctl kill KILL system/io.github.josthedude.tailguardd
    check "a crash does not leak" '[[ $(egress 2) != $HOME_IP ]]'
    sleep 1
    check "recovers after a crash" 'until_field windscribeUp true 60 && [[ $(egress 8) == *.* && $(egress 8) != $HOME_IP ]]'
    check "Tailscale still reaches them after a crash" 'ts_path'
    rpc '{"op":"set","key":"windscribe","value":false}' >/dev/null
    check "turning Windscribe off stays blocked" '[[ $(field state) == blocked && -z $(egress 3) ]]'
fi

echo "-- restore"
rpc '{"op":"diagnostics"}' | jq -rs 'map(.diagnostics // empty) | last' > build/diagnostics.txt; chown $SUDO_UID build/diagnostics.txt
rpc '{"op":"pause"}' >/dev/null
check "quitting restores the internet" '[[ $(egress) == $HOME_IP ]]'
$D uninstall; kill $FAILSAFE; sleep 1
AFTER=$(snapshot)
check "uninstall leaves routes, DNS and firewall as they were" '[[ $BEFORE == $AFTER ]]'
[[ $BEFORE == $AFTER ]] || diff <(print -r -- $BEFORE) <(print -r -- $AFTER)
check "uninstall removes every file" '! ls -d "/Library/Application Support/Tailguard" /Library/LaunchDaemons/io.github.josthedude.tailguardd.plist /var/run/tailguard /etc/resolver/ts.net 2>/dev/null'
exit $FAILED
