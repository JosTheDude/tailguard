<p align="center">
  <img src="docs/icon.png" width="128" alt="Tailguard app icon">
</p>

<h1 align="center">Tailguard</h1>

<p align="center">Juggling VPNs, Tailscale, and more at the same time? Tailguard runs WireGuard, Tailscale and a Cisco VPN side by side without breaking macOS networking, and lets you switch between saved configs and tailnets, or use several tailnets at once (beta).</p>

<p align="center">
  <a href="#install">Install</a> ·
  <a href="#how-it-works">How it works</a> ·
  <a href="SECURITY.md">Security</a> ·
  <a href="CONTRIBUTING.md">Contributing</a>
</p>

<p align="center">
  <img src="docs/connected.png" width="300" alt="Tailguard connected, showing WireGuard, Tailscale and Cisco">
  <img src="docs/blocked.png" width="300" alt="Tailguard in dark mode, blocking public traffic because WireGuard is down">
</p>

---

VPN apps each expect to own your routes, DNS and firewall, so they break each other. Windscribe's firewall, for example, drops your tailnet; turn it off and nothing stops a leak when the VPN fails. Tailguard replaces the separate apps with one coordinator:

- **Public traffic** and public DNS go through WireGuard, with any provider's config or your own server, or through a Tailscale exit node.
- **Your tailnet** keeps working: peer addresses, MagicDNS and approved subnet routes.
- **Your work or school** network goes through its Cisco VPN, and nothing else does.
- **Privacy mode** blocks public traffic whenever neither of those is up. Your tailnet stays reachable.

## Install

Needs an Apple silicon Mac with macOS 14 or later, and at least one of: a Tailscale account, a WireGuard config, or a login for a Cisco VPN.

```sh
brew install --cask JosTheDude/tap/tailguard
```

Or download the zip from [Releases](https://github.com/JosTheDude/tailguard/releases). The app is not notarized, so the first time you must allow it in System Settings > Privacy & Security. The Homebrew install does this for you.

To build it yourself you need [Go](https://go.dev/dl/) and the command line tools (`xcode-select --install`), but not Xcode. The first build also compiles openconnect and OpenSSL, which takes a few minutes.

```sh
git clone https://github.com/JosTheDude/tailguard.git
cd tailguard
./scripts/build.sh install
```

Then:

1. Quit your other VPN apps, including Tailscale, and stop them opening at login. Only one app can own your routes.
2. Click the shield in the menu bar and choose **Install Helper…**.
3. Set up the ones you use:
   - **WireGuard:** choose **Import Profile…** and pick a `.conf` file. Import more to switch between them.
   - **Tailscale:** turn it on and choose **Log In…**. This Mac joins your tailnet as a new device.
   - **Cisco:** pick or type your server, then turn it on and sign in.
4. If you want it, turn on **Privacy mode** in Settings.

### WireGuard configs

Most VPN providers let you download one, for example [Windscribe](https://windscribe.com/getconfig/wireguard). A config that covers all addresses (`AllowedIPs = 0.0.0.0/0`) carries your public traffic. One that lists only some networks carries just those, and can't be used with privacy mode. Tailguard needs exactly one `[Peer]`, an IPv4 server and an IPv4 address.

### Several tailnets

Choose **Add Tailnet…** in the panel's **Tailnet** menu to log in to another one, and use the same menu to switch. Each keeps its own login.

To stay connected to more than one, turn on **Use several tailnets at once** in **Settings → Tailscale**. It is a beta. The menu then turns each tailnet on and off, and devices in all of them work at the same time, by address and by name.

One of them is the main tailnet, which you choose in the same place. The others have a few limits:

- Only the main tailnet can use an exit node.
- If two devices have the same address, only the one in the main tailnet is reachable. The panel marks the other. Its admin can move one to another address.
- Custom DNS domains set in the admin console only work for the main tailnet. Device names work for all.
- If two tailnets share the same subnet, whichever connected first gets it.

**Settings → Tailscale** lists them all. Add one there from a custom server, such as your own [Headscale](https://headscale.net), or remove one. Removing only deletes this Mac's login: delete the device in that tailnet's admin console too.

### Exit nodes

If a device in your tailnet offers itself as an exit node, pick it in the panel's **Exit node** menu to send your public traffic through it. It replaces WireGuard: choosing one turns off a WireGuard profile that carries public traffic, and turning such a profile on clears the exit node. Privacy mode covers whichever is in use. Your local network stays reachable directly.

### Cisco VPNs

Works with servers made for Cisco Secure Client (AnyConnect) that sign you in on a web page. You sign in for every session; Tailguard can't reconnect one that has ended.

**Staying signed in.** Turning Cisco off normally logs you out. With **Settings → Cisco → Stay signed in when turned off**, turning it back on resumes the same session, with no sign-in or second step, for as long as the server keeps it. **Log Out** in the menu, switching server or group, and quitting all end it.

**Presets.** To put servers in the menu by name, add them in **Settings → Cisco**. Only a name and a server are required.

A preset's **login site** is the one your sign-in page is on. With it, Tailguard offers to keep that login in your Keychain and fill it in next time, leaving only a second step such as Duo to you. It works on pages that ask for the name and password together.

Presets are kept in `~/Library/Application Support/Tailguard/presets.json`. The file holds no secrets, so you can share it with others on the same VPN, or edit it by hand:

```json
[
  {
    "name": "Example University",
    "host": "vpn.example.edu",
    "group": "Students",
    "login": "login.example.edu"
  }
]
```

> [!NOTE]
> Only one real server has been tried so far. Not supported: servers that check your device with Cisco's software, groups that send all your traffic through the server, sign-in without a web page, custom ports and IPv6. Tailguard says so instead of connecting.

## Updating

When a new version is out, the menu bar panel says so. Tailguard never downloads or installs it for you.

```sh
brew upgrade --cask JosTheDude/tap/tailguard
```

If you downloaded the zip, replace the app with the new one. Then quit and reopen Tailguard, and choose **Update Helper…** when it offers to. Your profiles, settings and tailnets are kept. The tunnels drop for a moment while the helper restarts.

Coming from 0.1? Settings now has its own window, which you open with **Settings…** in the menu bar panel. [CHANGELOG.md](CHANGELOG.md) lists what else is new.

## Status

| Icon says | Meaning |
| --- | --- |
| Connected | WireGuard has a live handshake and Tailscale reports it is running, or an exit node carries your public traffic |
| Partly connected | Only one of those is up, only Cisco is on, or something needs attention |
| Connecting… | A tunnel is starting or being retried |
| Blocked | Privacy mode is stopping public traffic because neither WireGuard nor an exit node is carrying it |
| Off | Nothing is on and your network is untouched |

Tailguard never calls you connected because a process is running. It checks the WireGuard handshake, asks `tailscaled`, and in privacy mode asks the kernel whether the block is in force.

## Settings

The Settings window has these, plus your WireGuard profiles, tailnets, Cisco presets and the helper.

| Setting | Default | What it does |
| --- | --- | --- |
| Privacy mode | Off | Only WireGuard, your tailnet (with its exit node), the Cisco VPN and (optionally) your local network can send traffic |
| Allow local network in privacy mode | On | Keeps printers, AirDrop and your router reachable. DNS to the router stays blocked |
| Reconnect automatically | On | Retries WireGuard after failures, sleep and network changes |
| Open at login | Off | |
| Check for updates automatically | On | Asks GitHub for the newest version, at most once a day, when you open Tailguard |
| Stay signed in when turned off | Off | Keeps a Cisco session, so turning it back on needs no sign-in |

**Quit** turns everything off and restores your network. If the app crashes, the tunnels and the block stay up.

**Captive portals:** hotel and café sign-in pages can't load in privacy mode. Turn it off, sign in, and turn it back on.

## How it works

```mermaid
flowchart LR
    app[Tailguard.app] <-->|Unix socket, your user only| d[tailguardd, root]
    d --> wg[WireGuard]
    d --> ts[tailscaled]
    d --> oc[openconnect]
    d --> own[Routes, DNS, one pf anchor]
```

- `tailguardd` embeds [wireguard-go](https://git.zx2c4.com/wireguard-go/about/) and runs a bundled, unmodified [`tailscaled`](https://github.com/tailscale/tailscale). Login, keys and ACLs are Tailscale's own.
- The Cisco tunnel is a bundled, unmodified [openconnect](https://www.infradead.org/openconnect/), which only moves packets.
- WireGuard gets two half-internet routes. Tailnet and Cisco routes are more specific, so they win.
- All three run under a private group ID. In privacy mode, pf lets only that group past the tunnel, so the tunnels can connect while everything else is blocked.
- Nothing is written to your saved network settings or `/etc/pf.conf`.

[docs/architecture.md](docs/architecture.md) covers the design and why running the two official clients together was ruled out.

## Uninstall

Choose **Settings → Helper → Uninstall…**, then delete the app. That removes the helper, saved profiles and this Mac's keys for every tailnet. If you saved a Cisco login, forget it with the key button in **Settings → Cisco** first. Your presets stay in `~/Library/Application Support/Tailguard`. Delete the device in each tailnet's admin console too ([Tailscale's](https://login.tailscale.com/admin/machines)).

If you're stuck without a network, this does the same from Terminal:

```sh
sudo "/Library/Application Support/Tailguard/tailguardd" uninstall
```

## License

[MIT](LICENSE). Built apps include the licences of everything they bundle.

Tailguard is an independent project. It is not affiliated with or endorsed by Tailscale Inc., Windscribe Limited or Cisco Systems, whose names are used only to say what it works with.
