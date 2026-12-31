# Security

Please report vulnerabilities privately through [GitHub security advisories](https://github.com/JosTheDude/tailguard/security/advisories/new), not public issues. Leaks in privacy mode count.

## What to know

- **Root helper.** `tailguardd` runs as root to manage routes, DNS and pf. Only the user who installed it, and root, can talk to it. Any program running as that user can too, so it could turn privacy mode off.
- **Keys.** WireGuard, WARP and OpenVPN profiles, the token that can delete your WARP registration, and Tailscale state are stored root-only in `/Library/Application Support/Tailguard/state`. Keys are never logged, sent to the app or put in diagnostics. Delete the `.conf` or `.ovpn` you imported once you're done with it.
- **Profiles.** Script hooks such as `PostUp` are rejected, never run. `openvpn` runs as root and its profiles can run programs and read or write files, so an `.ovpn` file is never used as it is: Tailguard writes a new one from a short list of safe settings, and refuses a profile with anything else that matters. If a profile doesn't say how to check the server, Tailguard makes `openvpn` insist on a server certificate.
- **Special (Cisco, Fortinet, etc.) sessions.** You sign in on the server's own page, in a window inside the app, or type a password that the app passes to the bundled `openconnect`, running as you and not as root. That password is not saved. A GlobalProtect portal's password also goes to the gateway the portal picks. The session token goes to `openconnect` over a pipe and is never written to disk. Turning it off logs the session out, unless you chose **Stay signed in when turned off**. Then the helper keeps the token in memory, and anyone using your Mac account can turn the VPN back on without signing in, until you log out, quit, or the server ends the session. `openconnect` runs as root.
- **OpenVPN sign-ins.** Your username, password and codes go through the helper to `openvpn` over a socket only root can open. They are not saved or put in its arguments. Tailguard only opens a server's sign-in page in your browser if it is HTTPS.
- **Cloudflare WARP.** Cloudflare carries your internet traffic and can see where it goes, as any VPN provider can. Signing up is not an official interface, so it can stop working.
- **Saved VPN logins.** Only for a preset with a `login` site, and only if you say yes, your username and password are kept in your login Keychain. They are stored for that one site and only ever filled in there, over HTTPS. The key button in **Settings > Special** deletes them.
- **What a Cisco, GlobalProtect, Fortinet or OpenVPN server controls.** It chooses which addresses and domain names go through it. Tailguard refuses servers that only take all traffic, any route wider than a /8, routes that add up to more than a sixteenth of the internet, tailnet addresses and names, and whole suffixes such as `com`. If an OpenVPN server asks for all traffic and also names its own networks, only those go through it. Beyond that you are trusting whoever runs it.
- **Diagnostics.** Reports hide public and tailnet addresses, hardware addresses and tailnet names, but may name your VPN server. Read one before posting it.

## What privacy mode doesn't hide

- That you use WireGuard, WARP, OpenVPN or Tailscale, and which peers you connect to directly. Tailscale traffic goes over your normal connection, not through WireGuard.
- The lookup of a VPN server's name when connecting.
- What you send to networks behind one of those VPNs. Whoever runs it can see that.
- Anything in the moments between boot and the helper starting.

## Network requests

Besides the tunnels, Tailguard makes these kinds of request:

- `www.cloudflare.com/cdn-cgi/trace`, when WireGuard, WARP or an exit node connects and when you open the menu, to show your public IP.
- `github.com/JosTheDude/tailguard/releases/latest`, or `releases.atom` there if you get beta updates, at most once a day when you open the menu or Settings, to see if there is a new version. A check that fails is tried again the next time you open them. Turn it off in **Settings > General**.
- Your Cisco, GlobalProtect or Fortinet server, a GlobalProtect portal's gateway, and the sign-in pages it sends you to, when you choose a server or turn it on. An OpenVPN server's sign-in page opens in your browser.
- `api.cloudflareclient.com`, once when you set up WARP and once when you delete it. Setting up sends a new public key, the time you accepted the terms, the key and tunnel type, a fixed language (`en_US`), three empty fields it requires, and Tailguard's version. Not your name or your Mac's.
- The statistics server, at most once a day when you open the menu or Settings: Tailguard's version, the main number of your macOS version and the tools you chose. Never before you have seen the notice about it. It has no ID, and the server stores nothing about who sent it, though it and Cloudflare, which runs it, necessarily see your public address while answering. Turn it off in **Settings > General**. Builds with no `TailguardStatsURL` in `Info.plist` never send it.

## Post-quantum

No tunnel is sure to be post-quantum yet. WireGuard, WARP and Tailscale use Curve25519. Cloudflare's own app has post-quantum WARP over another protocol, MASQUE, which Tailguard does not speak. The OpenSSL bundled for `openconnect` and `openvpn` can do hybrid X25519MLKEM768 key exchange with a server that offers it. Many don't, and certificates stay classical.

Builds are ad-hoc signed and not notarized.
