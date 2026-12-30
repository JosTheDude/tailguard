# Security

Please report vulnerabilities privately through [GitHub security advisories](https://github.com/JosTheDude/tailguard/security/advisories/new), not public issues. Leaks in privacy mode count.

## What to know

- **Root helper.** `tailguardd` runs as root to manage routes, DNS and pf. Only the user who installed it, and root, can talk to it. Any program running as that user can too, so it could turn privacy mode off.
- **Keys.** WireGuard profiles and Tailscale state are stored root-only in `/Library/Application Support/Tailguard/state`. Keys are never logged, sent to the app or put in diagnostics. Delete the `.conf` you imported once you're done with it.
- **Profiles.** Script hooks such as `PostUp` are rejected, never run.
- **Special (Cisco, Fortinet, etc.) sessions.** You sign in on the server's own page, in a window inside the app, or type a password that the app passes to the bundled `openconnect`, running as you and not as root. That password is not saved. A GlobalProtect portal's password also goes to the gateway the portal picks. The session token goes to `openconnect` over a pipe and is never written to disk. Turning it off logs the session out, unless you chose **Stay signed in when turned off**. Then the helper keeps the token in memory, and anyone using your Mac account can turn the VPN back on without signing in, until you log out, quit, or the server ends the session. `openconnect` runs as root.
- **Saved VPN logins.** Only for a preset with a `login` site, and only if you say yes, your username and password are kept in your login Keychain. They are stored for that one site and only ever filled in there, over HTTPS. The key button in **Settings > Special** deletes them.
- **What a Cisco, GlobalProtect or Fortinet server controls.** It chooses which addresses and domain names go through it. Tailguard refuses servers that take all traffic, any route wider than a /8, routes that add up to more than a sixteenth of the internet, tailnet addresses and names, and whole suffixes such as `com`. Beyond that you are trusting whoever runs it.
- **Diagnostics.** Reports hide public and tailnet addresses, hardware addresses and tailnet names, but may name your VPN server. Read one before posting it.

## What privacy mode doesn't hide

- That you use WireGuard and Tailscale, and which peers you connect to directly. Tailscale traffic goes over your normal connection, not through WireGuard.
- The lookup of a VPN server's name when connecting.
- What you send to networks behind one of those VPNs. Whoever runs it can see that.
- Anything in the moments between boot and the helper starting.

## Network requests

Besides the tunnels, Tailguard makes three kinds of request:

- `www.cloudflare.com/cdn-cgi/trace`, when WireGuard connects and when you open the menu, to show your public IP.
- `github.com/JosTheDude/tailguard/releases/latest`, or `releases.atom` there if you get beta updates, at most once a day when you open the menu or Settings, to see if there is a new version. A check that fails is tried again the next time you open them. Turn it off in **Settings > General**.
- Your Cisco, GlobalProtect or Fortinet server, a GlobalProtect portal's gateway, and the sign-in pages it sends you to, when you choose a server or turn it on.

## Post-quantum

None of the tunnels is post-quantum yet. WireGuard and Tailscale use Curve25519. The bundled OpenSSL can do hybrid X25519MLKEM768 key exchange with a server that offers it. Many don't.

Builds are ad-hoc signed and not notarized.
