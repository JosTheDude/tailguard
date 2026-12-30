<p align="center">
  <img src="docs/icon.png" width="128" alt="Tailguard app icon">
</p>

<h1 align="center">Tailguard - The macOS Multi-VPN Router</h1>

<p align="center">Connect to WireGuard, Tailscale and a Cisco, GlobalProtect or Fortinet VPN at the same time, from one low-usage menu bar app.</p>
<p align="center">Deal with multiple tailnets? Tailguard lets you manage and connect to all of them <i>at the same time!</i></p>

<p align="center">
  <code>brew install --cask JosTheDude/tap/tailguard</code>
</p>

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

VPN apps fight each other. Turn one on and another stops working. For people who juggle multi-VPN setups for work, privacy, and personal life - it becomes impossible to maintain. Tailguard fixes this by running VPNs concurrently, so each one handles only its own traffic.

- **Browse privately.** Your internet traffic goes through any WireGuard VPN, or through one of your own Tailscale devices.
- **Reach your devices.** Everything on your Tailscale network (your tailnet) keeps working, by name and by address.
- **Reach work & school networks.** At work, school or anywhere else, only traffic for that network goes through its VPN: Cisco, or GlobalProtect and Fortinet (both in beta).
- **Stay covered.** Turn on privacy mode, and if your VPN drops, your internet traffic is blocked instead of leaking.
- **Free & open source.** Built by Barnav, so you can inspect the code, fork, or request whatever you need.

## Install

You need a Mac with Apple silicon and macOS 14 or later.

```sh
brew install --cask JosTheDude/tap/tailguard
```

Then open Tailguard and:

1. Quit your other VPN apps, including Tailscale, and stop them opening at login.
2. Click the shield in the menu bar and choose **Install Helper…**.
3. Turn on what you use:
   - **WireGuard:** choose **Import Profile…** and pick the `.conf` file from your VPN provider.
   - **Tailscale:** choose **Log In…**.
   - **Special** (Cisco, Fortinet, etc.): pick or type your server, then sign in.

<details>
<summary><b>Install without Homebrew</b></summary>

1. Download the zip from [Releases](https://github.com/JosTheDude/tailguard/releases/latest), open it, and drag Tailguard to Applications.
2. Open Tailguard. macOS stops it the first time, because the app is not notarized by Apple.
3. Go to **System Settings → Privacy & Security**, scroll down and choose **Open Anyway**.

</details>

<details>
<summary><b>Try the beta</b></summary>

Betas have new features early, and more bugs.

```sh
brew install --cask JosTheDude/tap/tailguard@beta
```

Already have Tailguard? Your settings and logins are kept either way:

- **From Homebrew:** run `brew uninstall --cask tailguard` first.
- **From the zip:** add `--force` to the command above.

Then open Tailguard and choose **Update Helper…** when it offers. `brew upgrade --cask tailguard@beta` gets you newer betas, and finished versions too.

Without Homebrew, download the zip of the newest version marked **Pre-release** from [Releases](https://github.com/JosTheDude/tailguard/releases) and follow the steps above.

</details>

<details>
<summary><b>Build it yourself</b></summary>

You need [Go](https://go.dev/dl/) and Apple's command line tools (`xcode-select --install`). The first build takes a few minutes.

```sh
git clone https://github.com/JosTheDude/tailguard.git
cd tailguard
./scripts/build.sh install
```

</details>

## Using it

### WireGuard

Most VPN providers let you download a WireGuard config, for example [Windscribe](https://windscribe.com/getconfig/wireguard). Import as many as you like and switch between them.

Some configs, often ones for a home or office, only cover certain networks. Those work too, but they don't carry the rest of your internet traffic, so privacy mode can't use them. Tailguard needs a config with one server (`[Peer]`) and IPv4 addresses.

### Exit nodes

An exit node is a device in your tailnet that your internet traffic can go through, such as a computer at home. If you have one, pick it in the panel's **Exit node** menu.

It takes the place of a WireGuard VPN, so turning one on turns the other off. Privacy mode covers both, and your local network still works.

### Several tailnets

Choose **Add Tailnet…** in the panel's **Tailnet** menu to log in to another one, then switch from the same menu. Each keeps its own login. To use your own server, such as [Headscale](https://headscale.net), add it in **Settings → Tailscale**.

To stay connected to more than one, turn on **Use several tailnets at once** in **Settings → Tailscale**. This is in beta. You choose one as the main tailnet, and the others have some limits:

- Only the main tailnet can use an exit node.
- If two devices have the same address, you reach the one in the main tailnet. The panel marks the other.
- Device names work everywhere, but extra domains set up by an admin only work in the main tailnet.
- If two tailnets share the same local network, the one that connected first is used.

Removing a tailnet only deletes this Mac's login. Delete the device in that tailnet's admin console too.

### Special (Cisco, Fortinet, etc.)

One of these can be on at a time, next to WireGuard and Tailscale. Choose its type under **Other Server**:

- **Cisco** Secure Client (AnyConnect).
- **GlobalProtect** (Palo Alto), in beta.
- **Fortinet** SSL VPN, in beta. Fortinet's IPsec VPNs don't work. If your sign-in is on a web page, choose **Use Web Page (SSO)…** when asked for a password.

You sign in on the server's web page, or with a password and any code it asks for.

- **Skip signing in again.** Turn on **Settings → Special → Stay signed in when turned off**, and turning it back on needs no sign-in for as long as the server allows. **Log Out**, switching server or group, and quitting all end it.
- **Save your servers.** Add them by name in **Settings → Special**.
- **Save your login.** Give a saved server its **login site**, the site your sign-in page is on. Tailguard then offers to keep your name and password in your Keychain and fill them in, leaving only a second step such as Duo. It works on pages that ask for both together.

> [!NOTE]
> Only one real server has been tried so far, a Cisco one with web sign-in. GlobalProtect, Fortinet and Cisco passwords have only been tested against stand-in servers. Tailguard can't connect to VPNs that carry all your traffic or need IPv6, Cisco servers with a custom port, or Cisco servers that check your device. GlobalProtect servers that check your device may connect but limit what you can reach.

<details>
<summary><b>Share saved servers with others</b></summary>

They are kept in `~/Library/Application Support/Tailguard/presets.json`. It holds no passwords, so you can share it or edit it by hand. Only `name` and `host` are required. For the other types, add `"type": "globalprotect"` or `"type": "fortinet"`. The `group` is then the gateway or the realm.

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

</details>

### Privacy mode

Turn it on in **Settings**. Whenever neither WireGuard nor an exit node is working, your internet traffic is blocked. Your tailnet, other VPN and, unless you turn it off, your local network stay reachable.

Hotel and café sign-in pages can't load in privacy mode. Turn it off, sign in, and turn it back on.

## What the icon means

| Icon says | Meaning |
| --- | --- |
| Connected | WireGuard and Tailscale are both working, or an exit node is carrying your internet traffic |
| Partly connected | Only some of it is on, or something needs attention |
| Connecting… | Starting, or trying again |
| Blocked | Privacy mode is blocking internet traffic because your VPN is down |
| Off | Nothing is on, and your network is untouched |

Tailguard checks that each connection really works before it says so.

## Settings

| Setting | Default | What it does |
| --- | --- | --- |
| Privacy mode | Off | Blocks internet traffic when your VPN is down |
| Allow local network in privacy mode | On | Keeps printers, AirDrop and your router reachable |
| Reconnect automatically | On | Brings WireGuard back after sleep, network changes and failures |
| Open at login | Off | Starts Tailguard with your Mac |
| Check for updates automatically | On | Asks GitHub for the newest version, at most once a day |
| Use several tailnets at once (beta) | Off | Stays connected to more than one tailnet |
| Stay signed in when turned off | Off | Turns the other VPN back on without a new sign-in |

**Quit** turns everything off and puts your network back. If the app crashes, your connections and the block stay up.

## Updating

Tailguard tells you when a new version is out. It never installs one by itself. To hear about betas too, turn on **Settings → General → Get beta updates**. It starts on if you use a beta.

```sh
brew upgrade --cask JosTheDude/tap/tailguard
```

Without Homebrew, download the new zip and replace the app. Either way, quit and reopen Tailguard, then choose **Update Helper…** when it offers. Your settings and logins are kept, and your connections drop for a moment. [CHANGELOG.md](CHANGELOG.md) lists what's new.

## How it works

The app you see is only the controls. A small helper runs in the background, starts each connection, and tells macOS which traffic goes where: your devices' addresses to Tailscale, private network addresses to their VPN, and the rest to WireGuard or your exit node.

Tailscale, Cisco, GlobalProtect and Fortinet connections use the open source [Tailscale](https://github.com/tailscale/tailscale) and [openconnect](https://www.infradead.org/openconnect/) programs, unmodified, and WireGuard uses its official [Go version](https://git.zx2c4.com/wireguard-go/about/). Your saved network settings are never changed.

[docs/architecture.md](docs/architecture.md) has the technical details.

## Something wrong?

[Open an issue](https://github.com/JosTheDude/tailguard/issues/new/choose). The form asks for what helps most. Report leaks and security problems [privately](https://github.com/JosTheDude/tailguard/security/advisories/new) instead.

## Uninstall

1. If you saved a VPN login, forget it with the key button in **Settings → Special**.
2. Choose **Settings → Helper → Uninstall…**. This removes the helper, your WireGuard profiles and this Mac's tailnet logins.
3. Delete the app, and delete this Mac in each tailnet's admin console ([Tailscale's](https://login.tailscale.com/admin/machines)).

Your saved VPN servers stay in `~/Library/Application Support/Tailguard`.

If you're stuck without a network, run this in Terminal to do step 2:

```sh
sudo "/Library/Application Support/Tailguard/tailguardd" uninstall
```

## License

[MIT](LICENSE). Built apps include the licences of everything they bundle.

Tailguard is an independent project. It is not affiliated with or endorsed by Tailscale Inc., Windscribe Limited, Cisco Systems, Palo Alto Networks or Fortinet, whose names are used only to say what it works with.
