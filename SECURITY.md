# Security

Please report vulnerabilities privately through [GitHub security advisories](https://github.com/JosTheDude/tailguard/security/advisories/new), not public issues. Leaks in privacy mode count.

## What to know

- **Root helper.** `tailguardd` runs as root to manage routes, DNS and pf. Only the user who installed it, and root, can talk to it. Any program running as that user can too, so it could turn privacy mode off.
- **Keys.** WireGuard profiles and Tailscale state are stored root-only in `/Library/Application Support/Tailguard/state`. Keys are never logged, sent to the app or put in diagnostics. Delete the `.conf` you imported once you're done with it.
- **Profiles.** Script hooks such as `PostUp` are rejected, never run.
- **Diagnostics.** Reports hide public and tailnet addresses, hardware addresses and tailnet names. Read one before posting it.

## What privacy mode doesn't hide

- That you use Windscribe and Tailscale, and which peers you connect to directly. Tailscale traffic goes over your normal connection, not through Windscribe.
- The lookup of the Windscribe server's name when connecting.
- Anything in the moments between boot and the helper starting.

## Network requests

Besides the two tunnels, Tailguard makes one kind of request: `checkip.windscribe.com`, when Windscribe connects and when you open the menu, to show your public IP.

Builds are ad-hoc signed and not notarized.
