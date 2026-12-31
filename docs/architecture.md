# Architecture

## Why not just run both apps?

That was tested first, on macOS 26.7 with Windscribe 2.26.9 and the standalone Tailscale 1.102.4:

| Windscribe firewall | Public traffic | Tailnet |
| --- | --- | --- |
| Off | Through Windscribe | Works, but nothing blocks a leak if the VPN drops |
| On | Through Windscribe at first, then failed after the firewall was toggled | Unreachable by address and by name |

Windscribe's firewall allows its own tunnel, its own server and private LAN ranges. It has no rule for `100.64.0.0/10` or for Tailscale's own connections, so both are dropped.

A Network Extension that carries both tunnels would need an Apple-granted entitlement and a paid signing identity. Two ordinary `utun` interfaces with a single owner for routes, DNS and pf need neither.

## Pieces

| Piece | Runs as | Job |
| --- | --- | --- |
| `Tailguard.app` | You | Shows status and sends requests. Has no privileges |
| `tailguardd` | root, launchd | Only writer of routes, DNS and pf. Runs WireGuard in-process |
| `tailscaled` | root, child of `tailguardd` | Upstream Tailscale, built with unused features left out |
| `openconnect` | root, child of `tailguardd` | Upstream openconnect, built with only OpenSSL. Moves packets for the other VPN tunnel. The app also runs it, as the user, to sign in |
| `openvpn` | root, child of `tailguardd` | Upstream OpenVPN, built with only OpenSSL and without plugins or compression. Moves packets for the OpenVPN tunnel |
| `telemetry/` | Cloudflare Worker | Counts usage statistics. Not part of the app |

The app and daemon exchange one JSON object per line over `/var/run/tailguard/tailguardd.sock`, which only the installing user can open. `daemon/server.go` is the whole interface.

## Routes

- WireGuard, when the profile covers everything: `0.0.0.0/1`, `128.0.0.0/1`, `::/1` and `8000::/1` on `utun8471`. The real default route is untouched, which is how the engines find Wi-Fi or Ethernet.
- WireGuard, when the profile lists only some networks: exactly those.
- Cloudflare WARP is a WireGuard profile that covers everything, on the same interface. Only one of the two can be on.
- The WireGuard server gets a host route through the physical gateway, so the tunnel never routes into itself.
- `tailscaled` adds tailnet and approved subnet routes on `utun8472`. They are longer prefixes, so they beat the halves above.
- An exit node: the same four halves, on `utun8472`. Only one of WireGuard and an exit node ever has them.
- With a profile that covers everything, IPv6 always enters the tunnel. If the profile has no IPv6 it is dropped there, not sent around it.
- OpenVPN: the VPN's own network and the ones the server sends, on `utun8470`. Its server is reached the same way as Special's, below.
- Special (Cisco, Fortinet, etc.): the networks the server sends, on `utun8473`. The VPN server itself is reached through WireGuard or the exit node when one carries public traffic, so the session has the same address as the sign-in, and over the physical network otherwise.
- Some providers, Windscribe included, also hand out `100.64.0.0/10` addresses. `tailscaled` notices and adds one route per peer instead of the whole range.

`tailscaled` runs `route` itself, and on macOS asks for an exit node as a literal default route. The Mac's own default already has that slot, so adding a second fails and deleting it could remove the Mac's. So `tailscaled` gets a `PATH` where `route` is `tailguardd`, which swaps in the halves and never deletes ones that WireGuard holds.

### Several tailnets

This is a beta setting. Without it only the main tailnet is ever on, and switching makes another one the main.

Each tailnet that is on has its own `tailscaled`, folder of keys and `utun`. The main one runs as described above, on `utun8472`. The others are on `utun8474` and up, and differ in three ways, because `tailscaled` does not expect company:

- **Routes.** Every `tailscaled` asks for all of `100.64.0.0/10`, the Tailscale IPv6 range and `100.100.100.100`. The `route` stand-in drops those for the others, and `tailguardd` adds one route per device instead, except for addresses another tailnet already uses. Subnet routes go through, and the stand-in stops one tailnet from deleting another's.
- **DNS settings.** Each `tailscaled` deletes every resolver file any `tailscaled` wrote. So the others run in a `sandbox-exec` profile that refuses to write `/etc/resolver` or run `scutil`, which they report as a health warning and otherwise ignore.
- **Names.** All of them would answer on `100.100.100.100`. For the others, `tailguardd` writes an `/etc/resolver` file that points the tailnet's domain at a port on `127.0.0.1`, and answers there by asking that `tailscaled` over its socket.

Making another tailnet the main one restarts both.

## DNS

A full-tunnel profile's resolver is published to the SystemConfiguration dynamic store as the default resolver. It is gone after a reboot and never touches saved settings. `tailscaled` adds `/etc/resolver` entries for tailnet names, which take priority. With an exit node it publishes a default resolver instead, and macOS ignores the search domain that comes with it, so `tailguardd` adds that domain in `/etc/resolver/search.tailguard`. The same file lists the domains of the other tailnets, so short names work in all of them, the main one first. A partial profile's resolver is only used for the domains in its `DNS` line.

The other VPN server's resolvers get `/etc/resolver` entries too, for the domains it sends and its own domain. Each file starts with `# Added by Tailguard`, so only those are removed. OpenVPN's are the same with `# Added by Tailguard for OpenVPN`, so turning one off leaves the other's alone. A public resolver from an OpenVPN server is ignored unless it is in one of the VPN's networks.

A VPN server's own name has to be looked up before the tunnel exists. `tailguardd` asks 1.1.1.1, then 9.9.9.9, directly, and falls back to the last address that worked. That one lookup is visible to your network.

## Special (Cisco, Fortinet, etc.)

Cisco, GlobalProtect and Fortinet share one tunnel, one code path in the daemon and `openconnect`, which reports every server's settings under Cisco's names. In the code all of it is still called `cisco`, after the first one. Only signing in differs:

| Type | Web page | Password |
| --- | --- | --- |
| Cisco | The exchange below | `openconnect --authenticate` |
| GlobalProtect | `prelogin.esp` names the page. The answer comes back in its headers or in a comment, and `openconnect --authenticate` trades it for a session | `openconnect --authenticate` |
| Fortinet | `/remote/saml/start`, until the server sets `SVPNCOOKIE` | `openconnect --authenticate` |

`openconnect --authenticate` runs in the app, as the user. Its questions have no marker, so the app treats a line that stays unfinished for 0.3 seconds as one and shows it. A GlobalProtect portal can pass the session on to a gateway with another name, and the daemon connects to that one.

For Cisco, the app signs in and the daemon connects. The app talks to the server the way Cisco Secure Client does, shows its login page in a web view, and trades the cookie that page sets for a session token. The daemon passes that token to `openconnect` on standard input.

`openconnect` normally runs a script that changes routes and DNS. Here the script is `tailguardd cisco-event`, which hands the server's settings back over a pipe, so the daemon stays the only writer. Anything but a split tunnel is refused.

A session token is never written to disk, so an ended session needs a new sign-in. Turning Cisco off logs the session off (`SIGTERM`), or with `KeepCisco` only disconnects (`SIGHUP`) and keeps the token in memory to resume. Logging off a kept session means connecting again for a moment, since only a connected `openconnect` can do it. While one lasts, `openconnect` reconnects by itself, and the daemon tells it to when the way to the server changes.

`scripts/openconnect.sh` builds it from pinned sources, because Homebrew's needs 13 more libraries and loads plugins from user-writable folders, which a root process must not.

## OpenVPN

`tailguardd` reads an `.ovpn` file against a list of settings and writes a new config from it. Settings that make no difference here are dropped, and anything unknown is refused by name. The config goes to `openvpn` on standard input, so the keys never reach a second file.

As with `openconnect`, the script is `tailguardd openvpn-event`, and `--route-noexec`, `--ifconfig-noexec` and `--dns-updown disable` keep `openvpn` from changing anything itself. The settings are put under Cisco's names and go through the same checks. `openvpn` only shares the newer `dns` option with its script when there is also an up script, so `/usr/bin/true` is one.

Passwords, codes, questions and sign-in pages go over `openvpn`'s management socket, in a folder only root can open. `openvpn` quits when that closes, so it cannot outlive the daemon.

It is started by hand like Special, and does not come back after the helper restarts.

`scripts/openvpn.sh` builds it from pinned sources. It is GPLv2, so `build.sh` puts its source next to the zip and the release attaches both.

## Cloudflare WARP

`tailguardd` makes a key, registers it at `api.cloudflareclient.com` and turns the answer into the profile `Cloudflare WARP`, which goes through the same reader as an imported one. The app can also import a profile under that name. The API is not public. Cloudflare limits clients that don't look like its own app, and Tailguard does not pretend to be it, so a refusal is expected and shown.

Deleting it removes the registration here first, then asks Cloudflare to. Uninstalling the helper does not ask.

## Choosing tools

The choice is only kept in the app's preferences (`tools`) and decides what is shown. The helper runs what is turned on and doesn't know about it, so the app shows any tool that is on.

## Privacy mode

The rules live in the anchor `com.apple/250.Tailguard`, which the stock `/etc/pf.conf` already evaluates. pf is enabled with a reference-counted token, so releasing it never switches pf off for something else.

Allowed out: loopback, our tunnels, the private group ID, DHCP, IPv6 neighbour discovery and, if enabled, private LAN ranges. Everything else is rejected, including DNS to the router. The rules keep no state. pf states are not tied to an interface, so a stateful rule could let a tunnel connection carry on over Wi-Fi after the tunnel drops.

The block is loaded before any route changes and removed after. It survives a daemon crash, because the rules live in the kernel and launchd restarts the daemon. It does not survive a reboot: there is a short gap until launchd starts the daemon.

## Staying quiet

- `tailscaled` state arrives over its notification bus.
- Network changes and wake-ups arrive over a routing socket.
- The WireGuard or WARP tunnel is checked twice a second for up to 15 seconds while connecting, then once per handshake lifetime (three minutes).
