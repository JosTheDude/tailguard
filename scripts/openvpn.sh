#!/bin/sh
# Builds openvpn as one file that needs only macOS, into .cache/openvpn. Takes a few minutes the first time.
# Homebrew's copy needs 4 more libraries and can load plugins, which a root process must not.
set -eu
cd "$(dirname "$0")/.."
OV=2.7.10 OV_SHA=0584613ade97a5ab67bf3e7b99feaaf6a70d50f8a2600a66cc32ed2458d64d63
SSL=3.5.10 SSL_SHA=809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03 # built again, because openconnect.sh keeps only its program
CACHE=$PWD/.cache STAMP="$OV $SSL $(shasum "$0" | cut -d' ' -f1)"
[ "$(cat "$CACHE/openvpn-stamp" 2>/dev/null)" != "$STAMP" ] || exit 0
WORK=$CACHE/openvpn-work
rm -rf "$WORK" && mkdir -p "$WORK"
cd "$WORK"
fetch() {
    for url in $2; do curl -fsSL --retry 3 --retry-all-errors -o "$1" "$url" && break; done
    echo "$3  $1" | shasum -a 256 -c -
    tar xf "$1"
}
fetch openvpn.tar.gz "https://swupdate.openvpn.net/community/releases/openvpn-$OV.tar.gz https://build.openvpn.net/downloads/releases/openvpn-$OV.tar.gz" $OV_SHA
fetch openssl.tar.gz "https://github.com/openssl/openssl/releases/download/openssl-$SSL/openssl-$SSL.tar.gz" $SSL_SHA
export MACOSX_DEPLOYMENT_TARGET=14.0
export GIT_CEILING_DIRECTORIES=$CACHE # or openvpn puts this repository's branch and commit in its version
JOBS=$(sysctl -n hw.ncpu)
# openssldir is a root-owned system folder, so nobody else can feed the root process an OpenSSL config
(cd "openssl-$SSL" && ./Configure darwin64-arm64-cc no-shared no-module no-engine no-apps no-tests no-docs \
    --prefix="$WORK/ssl" --openssldir=/private/etc/ssl && make -j"$JOBS" && make install_dev) > openssl.log 2>&1 || { tail -30 openssl.log; exit 1; }
# The compression stub talks to servers that expect compression's framing, without ever compressing
(cd "openvpn-$OV" && ./configure --disable-lzo --disable-lz4 --enable-comp-stub --disable-plugins --disable-pkcs11 --disable-ntlm \
    --disable-port-share --disable-dns-updown-by-default --disable-unit-tests \
    OPENSSL_CFLAGS="-I$WORK/ssl/include" OPENSSL_LIBS="-L$WORK/ssl/lib -lssl -lcrypto" && make -j"$JOBS") > openvpn.log 2>&1 || { tail -30 openvpn.log; exit 1; }
strip -o "$CACHE/openvpn" "openvpn-$OV/src/openvpn/openvpn"
if otool -L "$CACHE/openvpn" | tail -n +2 | grep -vE '^\s+(/usr/lib|/System)/'; then echo "openvpn needs more than macOS" >&2; exit 1; fi
{ printf '==== openvpn %s ====\n\n' $OV
  printf 'This is an unmodified copy, run as a separate program. Its complete source is at\nhttps://swupdate.openvpn.net/community/releases/openvpn-%s.tar.gz (SHA-256 %s)\nand scripts/openvpn.sh in https://github.com/JosTheDude/tailguard builds it. Every Tailguard release also\nhas that source attached.\n\n' $OV $OV_SHA
  cat "openvpn-$OV/COPYING" "openvpn-$OV/COPYRIGHT.GPL"
  printf '\n==== openssl %s (in openvpn) ====\n\n' $SSL; cat "openssl-$SSL/LICENSE.txt"; } > "$CACHE/openvpn-licenses.txt"
rm -f "$CACHE"/openvpn-*.tar.gz
mv openvpn.tar.gz "$CACHE/openvpn-$OV.tar.gz"
cd .. && rm -rf "$WORK"
echo "$STAMP" > openvpn-stamp
