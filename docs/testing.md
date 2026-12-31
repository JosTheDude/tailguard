# What has been tested

Tested on an Apple silicon MacBook Pro with macOS 26.7.3.

## Automated

`go test ./daemon` covers profile parsing, the firewall rules (checked by `pfctl`), status logic, redaction and a real WireGuard handshake over loopback. With `TAILSCALED=build/Tailguard.app/Contents/MacOS/tailscaled` it also takes the bundled `tailscaled` as far as a login link, and logs two of them in to stand-in control servers at the same time, looks up a name in the second, and makes it the main one. With `OPENCONNECT=` the bundled `openconnect`, it runs a Cisco session against a stand-in server: refused, accepted and logged off. With `OPENVPN=` the bundled `openvpn`, it runs sessions against a stand-in server. All need absolute paths. `bun test` in `telemetry/` covers what the statistics server accepts.

## Live, with `sudo scripts/acceptance.sh profile.conf`

These results, and the ones by hand below, are from 0.1.x with a Windscribe profile. They have not been repeated since WireGuard became generic and Cisco was added.

This installs the real daemon, interrupts the network for up to two minutes, and uninstalls itself.

| Check | Result |
| --- | --- |
| A fresh install changes nothing | Pass |
| Privacy mode blocks web, ping and router DNS, for root processes too | Pass |
| LAN access can be allowed or blocked | Pass |
| `tailscaled` reaches Tailscale while everything else is blocked | Pass |
| Public traffic leaves through Windscribe, and DNS works | Pass |
| Router DNS stays blocked with Windscribe up | Pass |
| Tailscale reaches its servers with Windscribe up, and again after a crash | Pass |
| Killing the daemon with Windscribe up does not expose the home address, and it reconnects | Pass |
| Turning Windscribe off keeps public traffic blocked | Pass |
| Quitting restores the internet | Pass |
| Uninstalling leaves routes, DNS and pf as they were, and no files | Pass |

An ordinary app that binds itself to Wi-Fi can go around Windscribe unless privacy mode is on.

These checks ran before anyone had logged in to Tailscale, on a network without IPv6.

## Live, by hand, logged in to a tailnet with both tunnels on

| Check | Result |
| --- | --- |
| SSH to a tailnet address, a short name and a full MagicDNS name, with privacy mode off and on | Pass |
| Public traffic leaves through Windscribe at the same time | Pass |
| Each tunnel turned off and on while the other stays up | Pass |
| Windscribe off in privacy mode: SSH works, public web is blocked | Pass |
| Both recover after `tailguardd` or `tailscaled` is killed | Pass |
| Both reconnect after a 35-second sleep with the lid closed | Pass |
| Both reconnect after changing Wi-Fi, with no routes left from the old network | Pass |
| Both reconnect by themselves after a reboot | Pass |
| Quitting removes the tunnels, routes and MagicDNS resolver files, and reopening reconnects both | Pass |

## Special (Cisco, Fortinet, etc.)

| Check | Result |
| --- | --- |
| A real university's server lists its groups, and selects the one asked for | Pass |
| A group the server no longer has, and a server that is not Cisco, give a clear error | Pass |
| It refuses a bad token, both at sign-in and in the bundled `openconnect` | Pass |
| A real sign-in connects, reaches internal hosts and leaves other traffic alone | Pass, on an earlier build with Homebrew's openconnect |
| Signing in to openconnect's own fake GlobalProtect and Fortinet servers: password, one-time code, choice of gateway and web page | Pass |
| Signing in to a fake Cisco server with a password and a code | Pass |
| GlobalProtect and Fortinet connect, stay signed in, resume and log off, without a real tunnel (`go test`) | Pass |

## OpenVPN

All with `go test`, the bundled `openvpn` 2.7.10 and a stand-in server on this Mac, over UDP and without a real tunnel.

| Check | Result |
| --- | --- |
| Profiles that run programs, use files or plugins, break out of a block or use weak ciphers are refused | Pass |
| Signs in with a password, and uses only the server's own networks when it also asks for all traffic | Pass |
| Reconnects, stops cleanly, and quits when the helper's socket closes | Pass |
| Stops after one wrong password | Pass |
| Asks the server's question, and opens only an HTTPS sign-in page | Pass |
| Refuses a server with another name, or with only a client's certificate | Pass |

## Cloudflare WARP

| Check | Result |
| --- | --- |
| Against a stand-in for Cloudflare (`go test`): signs up once, takes WireGuard's place and gives it back, handles a refusal and unusable answers, and deletes the registration | Pass |

## Headscale

| Check | Result |
| --- | --- |
| The bundled `tailscaled` logs in to a local Headscale 0.29.9 as two users and switches between them, without a real tunnel | Pass, before tailnets ran at the same time |

## Exit nodes

| Check | Result |
| --- | --- |
| On a local Headscale, without a real tunnel: an offered exit node is listed, chosen, cleared when WireGuard takes over, and refused when offline | Pass |
| With a real tunnel, on a network without IPv6: the public IPv4 address becomes the exit node's, IPv6 goes through it, and short names resolve | Pass |
| By hand: sites load in privacy mode, WireGuard clears the exit node, it survives sleep and a Wi-Fi change, and quitting restores the internet | Pass |
| By hand: Cisco signs in through an exit node, and stays up when it is cleared and chosen again | Pass |

## CPU and memory, with `sudo scripts/idle.sh profile.conf`

One 30-second run with Windscribe up, `tailscaled` waiting for a login and the app open. The Mac was in use, moving about 275 KB/s through the tunnel, so this is light use rather than idle.

| Process | CPU | Memory |
| --- | --- | --- |
| Tailguard | 0.0% | 76 MB |
| tailguardd | 6.8% | 26 MB |
| tailscaled | 0.5% | 32 MB |

## Not tested yet

- [ ] Setup from start to finish on a Mac that never had Tailguard
- [ ] The whole live list above on the current version
- [ ] All three tunnels on at once, and Cisco in privacy mode
- [ ] Cisco across sleep, a Wi-Fi change and a dropped WireGuard tunnel
- [ ] Any other Cisco server, or one with a password
- [ ] Any real GlobalProtect or Fortinet server
- [ ] Signing up for WARP with the real Cloudflare, which may refuse, and a real WARP tunnel
- [ ] OpenVPN as root: the interface, routes and DNS
- [ ] Any real OpenVPN server, TCP, `tls-auth`, `tls-crypt`, a key with a password, and a fixed challenge
- [ ] OpenVPN across sleep, a Wi-Fi change, and next to Special and privacy mode
- [ ] Choosing tools and setup by hand, with VoiceOver and the keyboard. Only snapshots so far
- [ ] Usage statistics from the app to a deployed server
- [ ] Split-tunnel WireGuard profiles on a real server
- [ ] IPv6 leaks, on a network that has IPv6
- [ ] Approved subnet routes
- [ ] Two real tailnets at once: SSH by address, short name and full name to a device in each, with privacy mode off and on
- [ ] Two real tailnets with an exit node on the main one, across sleep and a Wi-Fi change, and making the other one the main
- [ ] Two tailnets with a shared device address, and with a shared subnet
- [ ] Headscale with a real tunnel, and in privacy mode while WireGuard is down
- [ ] The exit node going offline: traffic must stop in privacy mode
- [ ] Sleep longer than a few minutes
- [ ] Captive portals
- [ ] CPU on a quiet Mac, and memory and battery against the two official apps
