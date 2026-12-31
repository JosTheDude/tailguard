# Contributing

You need Go and the Xcode command line tools.

```sh
go test ./daemon              # no root, no network
./scripts/build.sh            # build/Tailguard.app
./scripts/snapshot.sh         # renders the popover in every state to build/snapshots
sudo ./scripts/acceptance.sh  # live test: drops this Mac's network for up to two minutes
```

- `daemon/` is the root helper. Everything that changes the system goes through `Engine`, one change at a time.
- `telemetry/` is the server that counts usage statistics. `bun test` there needs nothing else.
- `app/` is the SwiftUI menu bar app. `Status` in `app/Client.swift` mirrors `Status` in `daemon/engine.go`.

Run the live test before changing routes, DNS or firewall rules, and say so in the pull request. Commits follow [Conventional Commits](https://www.conventionalcommits.org).

Out of scope: VPN protocols that none of WireGuard, `openconnect` and `openvpn` speaks, Cloudflare Zero Trust, offering this Mac as an exit node, statistics that could identify anyone or go beyond [what is sent now](README.md#usage-statistics), and an auto-updater.
