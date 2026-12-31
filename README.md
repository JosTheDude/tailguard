<p align="center">
  <img src="docs/icon.png" width="128" alt="Tailguard app icon">
</p>

<h1 align="center">Tailguard - The macOS Multi-VPN Router</h1>

<p align="center">Pick the tools you use: WireGuard, Cloudflare WARP, Tailscale, OpenVPN, and Cisco, GlobalProtect or Fortinet. Run them side by side from one low-usage menu bar app.</p>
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

- **Only what you use.** Choose your tools, and the app shows just those.
- **Browse privately.** Your internet traffic goes through any WireGuard VPN, Cloudflare WARP (in beta), or one of your own Tailscale devices.
- **Reach your devices.** Everything on your Tailscale network (your tailnet) keeps working, by name and by address.
- **Reach work & school networks.** At work, school or anywhere else, only traffic for that network goes through its VPN: Cisco, or GlobalProtect, Fortinet and OpenVPN (all in beta).
- **Stay covered.** Turn on privacy mode, and if your VPN drops, your internet traffic is blocked instead of leaking.
- **Free & open source.** Built by Barnav, so you can inspect the code, fork, or request whatever you need.

## Install

You need a Mac with Apple silicon and macOS 14 or later.

```sh
brew install --cask JosTheDude/tap/tailguard
```

Then open Tailguard and:

1. Choose your tools.
2. Install the helper, and quit your other VPN apps, including Tailscale. Stop them opening at login too.
3. Set up each tool, or skip it for now:
   - **WireGuard:** import the `.conf` file from your VPN provider.
   - **Cloudflare WARP:** accept Cloudflare's terms.
   - **Tailscale:** log in with your browser.
   - **Special** (Cisco, Fortinet, etc.): type your server.
   - **OpenVPN:** import the `.ovpn` file from your work, school or own server.
4. Click the shield in the menu bar to turn them on and off.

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

### Your tools

The panel and Settings show only the tools you chose. Change them in **Settings → Tools**, or from **Tools** in the panel. Removing one turns it off and keeps its profiles and logins. A tool that is on is always shown.

### WireGuard

Most VPN providers let you download a WireGuard config, for example [Windscribe](https://windscribe.com/getconfig/wireguard). Import as many as you like and switch between them.

Some configs, often ones for a home or office, only cover certain networks. Those work too, but they don't carry the rest of your internet traffic, so privacy mode can't use them. Tailguard needs a config with one server (`[Peer]`) and IPv4 addresses.

### Cloudflare WARP

In beta. [WARP](https://one.one.one.one) is Cloudflare's free VPN. It hides your traffic from the network you're on, but websites may still see roughly where you are. It takes WireGuard's place, so turning one on turns the other off. Privacy mode covers both.

The first time you turn it on, Tailguard asks you to accept [Cloudflare's terms](https://www.cloudflare.com/application/terms/) and registers this Mac, without an account.

- **Cloudflare may refuse.** It has no official way for other apps to sign up. Tailguard says that it is Tailguard, and Cloudflare limits apps that aren't its own. If it says no, try later or import a WireGuard config made for WARP with **Import…** in **Settings → Cloudflare WARP**.
- **Removing it.** Deleting it in **Settings → Cloudflare WARP** also asks Cloudflare to delete the registration.
- **Not for work accounts.** Cloudflare Zero Trust doesn't work.

### Exit nodes

An exit node is a device in your tailnet that your internet traffic can go through, such as a computer at home. If you have one, pick it in the panel's **Exit node** menu.

It takes the place of WireGuard or WARP, so turning one on turns the other off. Privacy mode covers all of them, and your local network still works.

### Several tailnets

Choose **Add Tailnet…** in the panel's **Tailnet** menu to log in to another one, then switch from the same menu. Each keeps its own login. To use your own server, such as [Headscale](https://headscale.net), add it in **Settings → Tailscale**.

To stay connected to more than one, turn on **Use several tailnets at once** in **Settings → Tailscale**. This is in beta. You choose one as the main tailnet, and the others have some limits:

- Only the main tailnet can use an exit node.
- If two devices have the same address, you reach the one in the main tailnet. The panel marks the other.
- Device names work everywhere, but extra domains set up by an admin only work in the main tailnet.
- If two tailnets share the same local network, the one that connected first is used.

Removing a tailnet only deletes this Mac's login. Delete the device in that tailnet's admin console too.

### Special (Cisco, Fortinet, etc.)

One of these can be on at a time, next to your other tools. Choose its type under **Other Server**:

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

### OpenVPN

In beta. Import the `.ovpn` file you were given, then turn OpenVPN on. It runs next to your other tools, including Special. If your server wants a password, a code or a sign-in page, Tailguard asks or opens it in your browser. Passwords and codes are not saved.

Only traffic for the server's own networks goes through it. Some profiles don't work:

- Ones that need other files. Everything has to be inside the `.ovpn` file, which can be up to 32 KB.
- Ones that only carry all your traffic, as most from consumer VPN providers do. For those, use the provider's WireGuard config.
- Ones that need IPv6, TAP, a proxy, real compression or an old cipher such as Blowfish.
- Networks that use the same addresses as Tailscale (`100.64.0.0/10`).

If a profile lists several server names, only the first one that can be looked up is used.

> [!NOTE]
> OpenVPN has only been tested against a stand-in server, not a real one.

### Privacy mode

Turn it on in **Settings**. Whenever none of WireGuard, WARP and an exit node is working, your internet traffic is blocked. Your tailnet, other VPNs and, unless you turn it off, your local network stay reachable.

Hotel and café sign-in pages can't load in privacy mode. Turn it off, sign in, and turn it back on.

## What the icon means

| Icon says | Meaning |
| --- | --- |
| Connected | Everything you turned on works. The panel says where your internet traffic goes |
| Partly connected | Something you turned on isn't working or needs attention |
| Connecting… | Starting, or trying again |
| Blocked | Privacy mode is blocking internet traffic because no VPN is carrying it |
| Off | Nothing is on, and your network is untouched |

Tailguard checks that each connection really works before it says so.

## Settings

| Setting | Default | What it does |
| --- | --- | --- |
| Privacy mode | Off | Blocks internet traffic when your VPN is down |
| Allow local network in privacy mode | On | Keeps printers, AirDrop and your router reachable |
| Reconnect automatically | On | Brings WireGuard or WARP back after sleep, network changes and failures |
| Open at login | Off | Starts Tailguard with your Mac |
| Check for updates automatically | On | Asks GitHub for the newest version, at most once a day |
| Share usage statistics | On | Counts versions and tools, without identifying you. [More](#usage-statistics) |
| Use several tailnets at once (beta) | Off | Stays connected to more than one tailnet |
| Stay signed in when turned off | Off | Turns the other VPN back on without a new sign-in |

**Quit** turns everything off and puts your network back. If the app crashes, your connections and the block stay up.

## Usage statistics

Once a day at most, when you open the menu or Settings, Tailguard sends its version, your macOS version (just the main number, such as 26) and the names of the tools you chose. This shows what people use and what to fix first.

It never sends an ID, addresses, server or profile names, errors, or what you do online. Like any server, ours has to see the address a report comes from, but it doesn't store it.

Tailguard tells you about this, with a switch and the exact text it sends, before sending anything. You can turn it off at any time in **Settings → General → Share usage statistics**. The [server's code](telemetry) is here too. A build with an empty `TailguardStatsURL` in `Resources/Info.plist` sends nothing.

## Updating

Tailguard tells you when a new version is out. It never installs one by itself. To hear about betas too, turn on **Settings → General → Get beta updates**. It starts on if you use a beta.

```sh
brew upgrade --cask JosTheDude/tap/tailguard
```

Without Homebrew, download the new zip and replace the app. Either way, quit and reopen Tailguard, then choose **Update Helper…** when it offers. Your settings and logins are kept, and your connections drop for a moment. [CHANGELOG.md](CHANGELOG.md) lists what's new.

## How it works

The app you see is only the controls. A small helper runs in the background, starts each connection, and tells macOS which traffic goes where: your devices' addresses to Tailscale, private network addresses to their VPN, and the rest to WireGuard, WARP or your exit node.

Tailscale, OpenVPN, Cisco, GlobalProtect and Fortinet connections use the open source [Tailscale](https://github.com/tailscale/tailscale), [OpenVPN](https://github.com/OpenVPN/openvpn) and [openconnect](https://www.infradead.org/openconnect/) programs, unmodified. WireGuard and WARP use WireGuard's official [Go version](https://git.zx2c4.com/wireguard-go/about/). Your saved network settings are never changed.

[docs/architecture.md](docs/architecture.md) has the technical details.

## Something wrong?

[Open an issue](https://github.com/JosTheDude/tailguard/issues/new/choose). The form asks for what helps most. Report leaks and security problems [privately](https://github.com/JosTheDude/tailguard/security/advisories/new) instead.

## Uninstall

1. If you saved a VPN login, forget it with the key button in **Settings → Special**.
2. If you use WARP, delete it in **Settings → Cloudflare WARP**, or its registration stays at Cloudflare.
3. Choose **Settings → Helper → Uninstall…**. This removes the helper, your WireGuard, WARP and OpenVPN profiles and this Mac's tailnet logins.
4. Delete the app, and delete this Mac in each tailnet's admin console ([Tailscale's](https://login.tailscale.com/admin/machines)).

Your saved VPN servers stay in `~/Library/Application Support/Tailguard`.

If you're stuck without a network, run this in Terminal to do step 3:

```sh
sudo "/Library/Application Support/Tailguard/tailguardd" uninstall
```

## License

[MIT](LICENSE). Built apps include the licences of everything they bundle. OpenVPN is a separate program under the GPLv2, and its source is attached to every release that has it.

Tailguard is an independent project. It is not affiliated with or endorsed by Tailscale Inc., Windscribe Limited, Cloudflare, OpenVPN Inc., Cisco Systems, Palo Alto Networks or Fortinet, whose names are used only to say what it works with.
