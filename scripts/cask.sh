#!/bin/sh
# Prints the Homebrew cask for the zip build.sh made. The release workflow pushes it to JosTheDude/homebrew-tap.
set -eu
cd "$(dirname "$0")/.."
VERSION=$(/usr/libexec/PlistBuddy -c "Print CFBundleShortVersionString" Resources/Info.plist)
SHA=$(shasum -a 256 "build/Tailguard-$VERSION.zip" | cut -d' ' -f1)
cat <<CASK
cask "tailguard" do
  version "$VERSION"
  sha256 "$SHA"

  url "https://github.com/JosTheDude/tailguard/releases/download/v#{version}/Tailguard-#{version}.zip"
  name "Tailguard"
  desc "Run Tailscale alongside your other VPNs from the menu bar"
  homepage "https://github.com/JosTheDude/tailguard"

  livecheck do
    url :url
    strategy :github_latest
  end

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
    Before uninstalling, choose Diagnostics > Uninstall Helper in the app,
    or use: brew uninstall --zap tailguard
  EOS
end
CASK
