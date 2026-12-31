#!/bin/sh
# Builds build/Tailguard.app and a release zip. Needs Go and the Xcode command line tools, not Xcode.
# Pass `install` to also copy it to /Applications and open it.
set -eu
cd "$(dirname "$0")/.."
APP=build/Tailguard.app
VERSION=$(/usr/libexec/PlistBuddy -c "Print CFBundleShortVersionString" Resources/Info.plist)
TS_VERSION=$(go list -m -f '{{.Version}}' tailscale.com | tr -d v)

# Tailscale's own feature switches. Drops servers and integrations Tailguard never uses; the client is unmodified.
OMIT="acme advertiseexitnode advertiseroutes appconnectors aws bird capture clientupdate cloud completion conn25 \
dbus debugeventbus desktop_sessions drive identityfederation iptables kube linuxdnsfight logtail netlog \
networkmanager oauthkey outboundproxy relayserver resolved sdnotify serve ssh synology systray taildrop tap tpm \
wakeonlan webclient"
TAGS=ts_include_cli$(for f in $OMIT; do printf ',ts_omit_%s' "$f"; done)

rm -rf build && mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
export CGO_ENABLED=1 GOARCH=arm64 GOFLAGS="-trimpath -buildvcs=false"
go build -ldflags "-s -w -X main.version=$VERSION" -o "$APP/Contents/MacOS/tailguardd" ./daemon
go build -tags "$TAGS" -ldflags "-s -w -X tailscale.com/version.shortStamp=$TS_VERSION -X tailscale.com/version.longStamp=$TS_VERSION-tailguard" \
    -o "$APP/Contents/MacOS/tailscaled" tailscale.com/cmd/tailscaled
swiftc -O -parse-as-library -swift-version 5 -target arm64-apple-macos14 app/*.swift -o "$APP/Contents/MacOS/Tailguard"

./scripts/openconnect.sh
cp .cache/openconnect "$APP/Contents/MacOS/"
./scripts/openvpn.sh
cp .cache/openvpn "$APP/Contents/MacOS/"
cp .cache/openvpn-*.tar.gz build/ # its licence wants the source to go out with every release

cp Resources/Info.plist "$APP/Contents/"
cp Resources/AppIcon.icns LICENSE "$APP/Contents/Resources/"
# Licence text of every Go module linked into the two binaries
{ go list -deps -f '{{with .Module}}{{if not .Main}}{{.Path}} {{.Version}} {{.Dir}}{{end}}{{end}}' ./daemon
  go list -deps -tags "$TAGS" -f '{{with .Module}}{{if not .Main}}{{.Path}} {{.Version}} {{.Dir}}{{end}}{{end}}' tailscale.com/cmd/tailscaled
  root=$(go env GOROOT); [ -f "$root/LICENSE" ] || root=$(dirname "$root") # Homebrew keeps it one level up
  echo "Go $(go env GOVERSION) $root"; } | sort -u | while read -r mod ver dir; do
    text=$(cat "$dir"/LICENSE* "$dir"/COPYING* "$dir"/NOTICE* 2>/dev/null || true)
    [ -n "$text" ] || { echo "no licence found for $mod" >&2; exit 1; }
    printf '==== %s %s ====\n\n%s\n\n' "$mod" "$ver" "$text"
done > "$APP/Contents/Resources/ThirdPartyLicenses.txt"
cat .cache/licenses.txt .cache/openvpn-licenses.txt >> "$APP/Contents/Resources/ThirdPartyLicenses.txt"
for bin in tailguardd tailscaled openconnect openvpn; do
    codesign --force --sign "${SIGN_IDENTITY:--}" --options runtime "$APP/Contents/MacOS/$bin"
done
codesign --force --sign "${SIGN_IDENTITY:--}" --options runtime "$APP"
ditto -c -k --keepParent "$APP" "build/Tailguard-$VERSION.zip"
echo "Built $APP and build/Tailguard-$VERSION.zip"

if [ "${1:-}" = install ]; then
    pkill -x Tailguard || true
    rm -rf /Applications/Tailguard.app && cp -R "$APP" /Applications/
    sleep 1; open /Applications/Tailguard.app # open fails while the old process is still quitting
fi
