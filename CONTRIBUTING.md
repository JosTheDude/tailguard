# Contributing

You need Go and the Xcode command line tools.

```sh
go test ./daemon              # no root, no network
./scripts/build.sh            # build/Tailguard.app
./scripts/snapshot.sh         # renders the popover in every state to build/snapshots
sudo ./scripts/acceptance.sh  # live test: drops this Mac's network for up to two minutes
```

- `daemon/` is the root helper. Everything that changes the system goes through `Engine`, one change at a time.
- `app/` is the SwiftUI menu bar app. `Status` in `app/Client.swift` mirrors `Status` in `daemon/engine.go`.

To see the setup steps on a Mac that is already set up, run `build/Tailguard.app/Contents/MacOS/Tailguard -showSetup YES`. It uses the real helper, so what you pick is real.

Run the live test before changing routes, DNS or firewall rules, and say so in the pull request. Commits follow [Conventional Commits](https://www.conventionalcommits.org).

Out of scope: VPN protocols that neither WireGuard nor `openconnect` speaks, offering this Mac as an exit node, analytics, and an auto-updater.
