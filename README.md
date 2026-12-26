<p align="center">
  <img src="docs/icon.png" width="128" alt="Tailguard app icon">
</p>

<h1 align="center">Tailguard</h1>

<p align="center">Tailscale and Windscribe, on at the same time, in one small macOS menu bar app.</p>

<p align="center">
  <a href="#install">Install</a> ·
  <a href="#how-it-works">How it works</a> ·
  <a href="SECURITY.md">Security</a> ·
  <a href="CONTRIBUTING.md">Contributing</a>
</p>

<p align="center">
  <img src="docs/connected.png" width="300" alt="Tailguard connected, showing both tunnels and tailnet devices">
  <img src="docs/blocked.png" width="300" alt="Tailguard in dark mode, blocking public traffic because Windscribe is down">
</p>

---

Run the two official apps together and Windscribe's firewall drops your tailnet. Turn that firewall off and nothing stops a leak when the VPN fails. Tailguard replaces both apps with one coordinator:

- **Public traffic** and public DNS go through Windscribe.
- **Your tailnet** keeps working: peer addresses, MagicDNS and approved subnet routes.
- **Privacy mode** blocks public traffic whenever Windscribe is not up. Your tailnet stays reachable.
- **It stays quiet.** Changes are pushed, not polled. No Dock icon, analytics, account or auto-updater.

> [!WARNING]
> Tailguard is new. [What has been tested](docs/testing.md) lists what is proven on a real Mac and what is not. Don't rely on it yet where a leak would put you at risk.

## Install

Needs an Apple silicon Mac with macOS 14 or later, a Tailscale account and a Windscribe plan that can generate WireGuard configs.

```sh
brew install --cask JosTheDude/tap/tailguard
```

Or download the zip from [Releases](https://github.com/JosTheDude/tailguard/releases). The app is not notarized, so the first time you must allow it in System Settings > Privacy & Security. The Homebrew install does this for you.

To build it yourself you need [Go](https://go.dev/dl/) and the command line tools (`xcode-select --install`), but not Xcode.

```sh
git clone https://github.com/JosTheDude/tailguard.git
cd tailguard
./scripts/build.sh install
```

Then:

1. Quit the Tailscale and Windscribe apps, and stop them opening at login. Only one app can own your routes.
2. Click the shield in the menu bar and choose **Install Helper…**.
3. Generate a WireGuard config with [Windscribe's config generator](https://windscribe.com/getconfig/wireguard) and choose **Import Profile…**. Import more to switch between locations.
4. Turn on **Tailscale** and choose **Log In…**. This Mac joins your tailnet as a new device.
5. Turn on **Windscribe**, then **Privacy mode** in Settings.

## Status

| Icon says | Meaning |
| --- | --- |
| Connected | Windscribe has a live handshake and Tailscale reports it is running |
| Partly connected | One of them is up, or one needs attention |
| Connecting… | A tunnel is starting or being retried |
| Blocked | Privacy mode is stopping public traffic because Windscribe is not up |
| Off | Nothing is on and your network is untouched |

Tailguard never calls you connected because a process is running. It checks the WireGuard handshake, asks `tailscaled`, and in privacy mode asks the kernel whether the block is in force.

## Settings

| Setting | Default | What it does |
| --- | --- | --- |
| Privacy mode | Off | Only Windscribe, your tailnet and (optionally) your local network can send traffic |
| Allow local network in privacy mode | On | Keeps printers, AirDrop and your router reachable. DNS to the router stays blocked |
| Reconnect automatically | On | Retries after failures, sleep and network changes |
| Open at login | Off | |

**Quit** turns everything off and restores your network. If the app crashes, the tunnels and the block stay up.

**Captive portals:** hotel and café sign-in pages can't load in privacy mode. Turn it off, sign in, and turn it back on.

## How it works

```mermaid
flowchart LR
    app[Tailguard.app] <-->|Unix socket, your user only| d[tailguardd, root]
    d --> wg[WireGuard to Windscribe]
    d --> ts[tailscaled]
    d --> own[Routes, DNS, one pf anchor]
```

- `tailguardd` embeds [wireguard-go](https://git.zx2c4.com/wireguard-go/about/) and runs a bundled, unmodified [`tailscaled`](https://github.com/tailscale/tailscale). Login, keys and ACLs are Tailscale's own.
- Windscribe gets two half-internet routes. Tailnet routes are more specific, so they win.
- Both engines run under a private group ID. In privacy mode, pf lets only that group past the tunnel, so the tunnels can connect while everything else is blocked.
- Nothing is written to your saved network settings or `/etc/pf.conf`.

[docs/architecture.md](docs/architecture.md) covers the design and why running the two official clients together was ruled out.

## Uninstall

Choose **Diagnostics → Uninstall Helper…**, then delete the app. That removes the helper, saved profiles and this Mac's Tailscale keys. Remove the device from your [Tailscale admin console](https://login.tailscale.com/admin/machines) too.

If you're stuck without a network, this does the same from Terminal:

```sh
sudo "/Library/Application Support/Tailguard/tailguardd" uninstall
```

## License

[MIT](LICENSE). Built apps include the licences of everything they bundle.

Tailguard is an independent project. It is not affiliated with or endorsed by Tailscale Inc. or Windscribe Limited, whose names are used only to say what it works with.
