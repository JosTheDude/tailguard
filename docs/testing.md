# What has been tested

Tested on an Apple silicon MacBook Pro with macOS 26.7.3.

## Automated

`go test ./daemon` covers profile parsing, the firewall rules (checked by `pfctl`), status logic, redaction and a real WireGuard handshake over loopback. With `TAILSCALED=build/Tailguard.app/Contents/MacOS/tailscaled` it also takes the bundled `tailscaled` as far as a login link.

## Live, with `sudo scripts/acceptance.sh`

This installs the real daemon, interrupts the network for up to two minutes, and uninstalls itself.

| Check | Result |
| --- | --- |
| A fresh install changes nothing | Pass |
| Privacy mode blocks web, ping and router DNS, for root processes too | Pass |
| LAN access can be allowed or blocked | Pass |
| `tailscaled` reaches Tailscale while everything else is blocked | Pass |
| Quitting restores the internet | Pass |
| Uninstalling leaves routes, DNS and pf as they were, and no files | Pass |

## Not tested yet

- [ ] Public traffic, DNS and IPv6 through Windscribe (`sudo scripts/acceptance.sh profile.conf`)
- [ ] No leak while the daemon crashes with Windscribe up, and recovery after
- [ ] SSH to a tailnet address and a MagicDNS name with both tunnels on
- [ ] Approved subnet routes
- [ ] Sleep and wake, changing Wi-Fi, captive portals, reboot
- [ ] Memory and battery with both tunnels on, against the two official apps
