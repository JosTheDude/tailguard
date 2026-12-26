# What has been tested

Tested on an Apple silicon MacBook Pro with macOS 26.7.3.

## Automated

`go test ./daemon` covers profile parsing, the firewall rules (checked by `pfctl`), status logic, redaction and a real WireGuard handshake over loopback. With `TAILSCALED=build/Tailguard.app/Contents/MacOS/tailscaled` it also takes the bundled `tailscaled` as far as a login link.

## Live, with `sudo scripts/acceptance.sh profile.conf`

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

The Windscribe checks ran before anyone had logged in to Tailscale, on a network without IPv6.

## CPU and memory, with `sudo scripts/idle.sh profile.conf`

One 30-second run with Windscribe up, `tailscaled` waiting for a login and the app open. The Mac was in use, moving about 275 KB/s through the tunnel, so this is light use rather than idle.

| Process | CPU | Memory |
| --- | --- | --- |
| Tailguard | 0.0% | 76 MB |
| tailguardd | 6.8% | 26 MB |
| tailscaled | 0.5% | 32 MB |

## Not tested yet

- [ ] IPv6 leaks, on a network that has IPv6
- [ ] SSH to a tailnet address and a MagicDNS name with both tunnels on
- [ ] Approved subnet routes
- [ ] Sleep and wake, changing Wi-Fi, captive portals, reboot
- [ ] CPU on a quiet Mac, and memory and battery against the two official apps
