#!/bin/sh
# Builds openconnect as one file that needs only macOS, into .cache/openconnect. Takes a few minutes the first time.
# Homebrew's copy needs 13 more libraries, loads plugins from user-writable folders, and only runs on new macOS versions.
set -eu
cd "$(dirname "$0")/.."
OC=9.21 OC_SHA=5b32369467db6e5f317aa1ed12cfcbb81ed00bdbc765450b6bfcbdc300944a58
SSL=3.5.10 SSL_SHA=809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03
CACHE=$PWD/.cache STAMP="$OC $SSL $(shasum "$0" | cut -d' ' -f1)"
[ "$(cat "$CACHE/stamp" 2>/dev/null)" != "$STAMP" ] || exit 0
WORK=$CACHE/work
rm -rf "$WORK" && mkdir -p "$WORK"
cd "$WORK"
fetch() {
    for url in $2; do curl -fsSL --retry 3 --retry-all-errors -o "$1" "$url" && break; done
    echo "$3  $1" | shasum -a 256 -c -
    tar xf "$1"
}
fetch openconnect.tar.gz "https://www.infradead.org/openconnect/download/openconnect-$OC.tar.gz https://distfiles.macports.org/openconnect/openconnect-$OC.tar.gz" $OC_SHA
fetch openssl.tar.gz "https://github.com/openssl/openssl/releases/download/openssl-$SSL/openssl-$SSL.tar.gz" $SSL_SHA
export MACOSX_DEPLOYMENT_TARGET=14.0
JOBS=$(sysctl -n hw.ncpu)
# openssldir is a root-owned system folder, so nobody else can feed the root process an OpenSSL config
(cd "openssl-$SSL" && ./Configure darwin64-arm64-cc no-shared no-module no-engine no-apps no-tests no-docs \
    --prefix="$WORK/ssl" --openssldir=/private/etc/ssl && make -j"$JOBS" && make install_dev) > openssl.log 2>&1 || { tail -30 openssl.log; exit 1; }
# configure insists on pkg-config, but every library is given below, so this one only says it exists
printf '#!/bin/sh\ncase $1 in --atleast-pkgconfig-version) exit 0 ;; esac\nexit 1\n' > pkg-config && chmod +x pkg-config
SDK=$(xcrun --show-sdk-path)
(cd "openconnect-$OC" && PKG_CONFIG="$WORK/pkg-config" ./configure --disable-shared --enable-static --disable-nls --disable-docs \
    --without-gnutls --with-openssl --with-vpnc-script=/usr/bin/false --without-libproxy --without-stoken --without-libpcsclite \
    --without-libpskc --without-gssapi --without-lz4 \
    OPENSSL_CFLAGS="-I$WORK/ssl/include" OPENSSL_LIBS="-L$WORK/ssl/lib -lssl -lcrypto" \
    LIBXML2_CFLAGS="-I$SDK/usr/include/libxml2" LIBXML2_LIBS=-lxml2 ZLIB_CFLAGS= ZLIB_LIBS=-lz && make -j"$JOBS") > openconnect.log 2>&1 || { tail -30 openconnect.log; exit 1; }
strip -o "$CACHE/openconnect" "openconnect-$OC/openconnect"
if otool -L "$CACHE/openconnect" | tail -n +2 | grep -vE '^\s+(/usr/lib|/System)/'; then echo "openconnect needs more than macOS" >&2; exit 1; fi
{ printf '==== openconnect %s ====\n\n' $OC; cat "openconnect-$OC/COPYING.LGPL"
  printf '\n==== openssl %s ====\n\n' $SSL; cat "openssl-$SSL/LICENSE.txt"; } > "$CACHE/licenses.txt"
cd .. && rm -rf "$WORK"
echo "$STAMP" > stamp
