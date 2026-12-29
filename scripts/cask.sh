#!/bin/sh
# Prints the Homebrew cask for the zip build.sh made: tailguard, or tailguard@beta if given as $1.
# The release workflow pushes it to JosTheDude/homebrew-tap.
set -eu
cd "$(dirname "$0")/.."
VERSION=$(/usr/libexec/PlistBuddy -c "Print CFBundleShortVersionString" Resources/Info.plist)
SHA=$(shasum -a 256 "build/Tailguard-$VERSION.zip" | cut -d' ' -f1)
NAME=${1:-tailguard}
case $NAME in
tailguard) OTHER=tailguard@beta LIVECHECK='url :url
    strategy :github_latest' ;;
tailguard@beta) OTHER=tailguard LIVECHECK='skip "Updated by the release workflow"' ;;
*) echo "unknown cask $NAME" >&2; exit 1 ;;
esac
cat <<CASK
cask "$NAME" do
  version "$VERSION"
  sha256 "$SHA"

  url "https://github.com/JosTheDude/tailguard/releases/download/v#{version}/Tailguard-#{version}.zip"
  name "Tailguard"
  desc "Run Tailscale alongside your other VPNs from the menu bar"
  homepage "https://github.com/JosTheDude/tailguard"

  livecheck do
    $LIVECHECK
  end

  conflicts_with cask: "$OTHER"
  depends_on arch: :arm64
  depends_on macos: :sonoma

  app "Tailguard.app"

  # Release builds are not notarized, so Gatekeeper would block the first launch.
  postflight_steps do
    run "/usr/bin/xattr", args: ["-dr", "com.apple.quarantine", "{{appdir}}/Tailguard.app"]
  end

  uninstall quit: "io.github.josthedude.Tailguard"

  # Not in uninstall: upgrades run that too, and it would delete saved profiles.
  zap script: {
        executable:   "/Library/Application Support/Tailguard/tailguardd",
        args:         ["uninstall"],
        sudo:         true,
        must_succeed: false,
      },
      trash:  "~/Library/Preferences/io.github.josthedude.Tailguard.plist"

  caveats <<~EOS
    Before uninstalling, choose Settings > Helper > Uninstall in the app,
    or use: brew uninstall --zap $NAME
  EOS
end
CASK
