#!/bin/sh
# Checks the keys, signatures, and certificates for ACME against openssl:
# test/tools/crypto_files.goose writes them, from a key it generates and from
# one openssl generated (SEC 1's "EC PRIVATE KEY"), and openssl checks each:
# the key is P-256 and public_xy its point, the ES256 signature verifies
# (dgst -verify), the CSR's signature verifies and it names both names (req
# -verify), the self-signed certificate verifies against itself, and the
# challenge certificate has RFC 8737's form (x509 -text). Then
# test/tools/covers.goose reads a certificate openssl made with IPv4 and IPv6
# addresses: covers finds each address in any spelling and no other, a name
# only in the subject's common name, a URI, or an email address is never
# covered, and not_after is openssl's notAfter, up to 9999-12-31.
#
# GOOSE names the compiler, CC the C compiler, and OPENSSL the openssl command.
set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
. "$root/scripts/goose.sh"
openssl=${OPENSSL:-openssl}
work=$root/build/crypto
rm -rf "$work"
mkdir -p "$work"

fails=0
pass() { echo "  PASS $*"; }
fail() {
    echo "  FAIL $*"
    fails=$((fails + 1))
}

echo "== build test/tools/crypto_files.goose"
"$GOOSE" build ${CC:+--cc "$CC"} -o "$work/crypto_files" "$root/test/tools/crypto_files.goose" |
    grep -v '^parsed\|^typechecked\|^bce\|^wrote' || :
[ -x "$work/crypto_files" ] || { echo "test-crypto.sh: the build failed"; exit 1; }
echo "client: $("$openssl" version)"

# Checks the files in $1, made from the key described by $2.
check() {
    d=$1
    what=$2
    "$openssl" pkey -in "$d/key.pem" -pubout -out "$d/pub.pem" 2>/dev/null
    text=$("$openssl" pkey -in "$d/key.pem" -noout -text 2>/dev/null || :)
    printf '%s\n' "$text" | grep -q 'NIST CURVE: P-256\|ASN1 OID: prime256v1' && pass "$what: key.pem is P-256" ||
        fail "$what: key.pem: $text"
    # The point, after its 04 prefix, as pkey -text prints it.
    point=$(printf '%s\n' "$text" | sed -n '/^pub:/,/^[A-Z]/p' | grep '^ ' | tr -d ' :\n')
    xy=$(od -An -v -tx1 "$d/xy.bin" | tr -d ' \n')
    [ "$point" = "04$xy" ] && pass "$what: public_xy is the key's point" || fail "$what: public_xy $xy, point $point"
    out=$("$openssl" dgst -sha256 -verify "$d/pub.pem" -signature "$d/sig.der" "$d/data.txt" 2>&1 || :)
    [ "$out" = "Verified OK" ] && pass "$what: dgst -verify: the ES256 signature $out" || fail "$what: dgst -verify: $out"
    printf 'x' >>"$d/data.txt"
    out=$("$openssl" dgst -sha256 -verify "$d/pub.pem" -signature "$d/sig.der" "$d/data.txt" 2>&1 || :)
    [ "$out" != "Verified OK" ] && pass "$what: dgst -verify: other data fails" || fail "$what: other data verified"
    out=$("$openssl" req -in "$d/csr.der" -inform DER -verify -noout -text 2>&1 || :)
    printf '%s\n' "$out" | grep -qi 'verify OK\|Certificate request self-signature verify OK' &&
        pass "$what: req -verify: the CSR's signature verifies" || fail "$what: req -verify: $out"
    printf '%s\n' "$out" | grep -q 'DNS:example.test, DNS:www.example.test' &&
        pass "$what: the CSR names example.test and www.example.test" || fail "$what: the CSR's names: $out"
    printf '%s\n' "$out" | grep -q 'Subject: CN *= *example.test' &&
        pass "$what: the CSR's subject is CN=example.test" || fail "$what: the CSR's subject: $out"
    "$openssl" req -in "$d/csr.der" -inform DER -pubkey -noout >"$d/csr-pub.pem" 2>/dev/null
    cmp -s "$d/csr-pub.pem" "$d/pub.pem" && pass "$what: the CSR carries the key" || fail "$what: the CSR's key differs"
    out=$("$openssl" verify -CAfile "$d/cert.pem" "$d/cert.pem" 2>&1 || :)
    case $out in *": OK") pass "$what: the self-signed certificate verifies against itself" ;;
    *) fail "$what: verify: $out" ;; esac
    out=$("$openssl" x509 -in "$d/challenge.pem" -noout -text 2>&1 || :)
    printf '%s\n' "$out" | grep -q '1\.3\.6\.1\.5\.5\.7\.1\.31: critical' &&
        pass "$what: x509 -text: the challenge certificate's acmeIdentifier is critical" ||
        fail "$what: x509 -text: $out"
    sans=$(printf '%s\n' "$out" | grep -A1 'Subject Alternative Name' | tail -1 | tr -d ' ')
    [ "$sans" = "DNS:example.test" ] && pass "$what: x509 -text: its only name is $sans" ||
        fail "$what: its names: $sans"
    want=$(printf 'token.thumbprint' | "$openssl" dgst -sha256 -r | cut -d' ' -f1)
    got=$("$openssl" asn1parse -in "$d/challenge.pem" 2>/dev/null |
        grep -A2 ':1\.3\.6\.1\.5\.5\.7\.1\.31\|acmeIdentifier' | grep -o '\[HEX DUMP\]:.*' | sed 's/.*://' |
        tr 'A-F' 'a-f' || :)
    [ "$got" = "0420$want" ] && pass "$what: its acmeIdentifier is an OCTET STRING of the SHA-256" ||
        fail "$what: its acmeIdentifier is ${got:-missing}, not 0420$want"
    "$openssl" x509 -in "$d/challenge.pem" -noout -pubkey >"$d/challenge-pub.pem" 2>/dev/null
    cmp -s "$d/challenge-pub.pem" "$d/pub.pem" && pass "$what: the challenge certificate carries the key" ||
        fail "$what: the challenge certificate's key differs"
}

echo
echo "== A key from key_generate"
mkdir -p "$work/generated"
"$work/crypto_files" "$work/generated"
check "$work/generated" generated

echo
echo "== A key from openssl, read with key_from_pem"
mkdir -p "$work/openssl"
"$openssl" ecparam -name prime256v1 -genkey -noout -out "$work/openssl.key" 2>/dev/null
"$work/crypto_files" "$work/openssl" "$work/openssl.key"
check "$work/openssl" "openssl's"
"$openssl" pkey -in "$work/openssl.key" -pubout -out "$work/openssl-pub.pem" 2>/dev/null
cmp -s "$work/openssl-pub.pem" "$work/openssl/pub.pem" && pass "key_pem holds openssl's key" ||
    fail "key_pem's key isn't openssl's"

echo
echo "== covers and not_after on a certificate from openssl (test/tools/covers.goose)"
"$GOOSE" build ${CC:+--cc "$CC"} -o "$work/covers" "$root/test/tools/covers.goose" |
    grep -v '^parsed\|^typechecked\|^bce\|^wrote' || :
[ -x "$work/covers" ] || { echo "test-crypto.sh: the build failed"; exit 1; }
# A certificate $1.crt and its key $1.key, for the subject's common name $2,
# with subjectAltName $3 if given, and valid for 2 days or as the options $4
# say. Git Bash would turn /CN=... into a path.
cert() {
    # shellcheck disable=SC2086 # $4 is options, split
    MSYS2_ARG_CONV_EXCL=/CN= "$openssl" req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
        ${4:--days 2} -subj "/CN=$2" ${3:+-addext "subjectAltName=$3"} -keyout "$work/$1.key" \
        -out "$work/$1.crt" 2>/dev/null || fail "openssl req for $1"
}
# What covers says of $1.crt for each "HOST: true|false" after it.
covered() {
    c=$1
    shift
    hosts=
    for w in "$@"; do hosts="$hosts ${w%: *}"; done
    # shellcheck disable=SC2086 # the hosts have no spaces
    out=$("$work/covers" "$work/$c.crt" "$work/$c.key" $hosts 2>&1 || :)
    for want in "$@"; do
        printf '%s\n' "$out" | grep -qxF "$want" && pass "covers, $c: $want" || fail "covers, $c: $want, got: $out"
    done
}
cert ip example.com "DNS:www.example.com,IP:192.0.2.1,IP:2001:db8::1"
covered ip "www.example.com: true" "example.com: false" "192.0.2.1: true" "192.0.2.2: false" \
    "2001:db8::1: true" "2001:DB8:0:0:0:0:0:1: true" "2001:db8::2: false" "[2001:db8::1]: false" \
    "::ffff:192.0.2.1: false"
# The common name never counts, as browsers have it, with or without a DNS name.
cert cn cn.example.com
covered cn "cn.example.com: false"
cert cn-ip cn.example.com "IP:192.0.2.1"
covered cn-ip "cn.example.com: false" "192.0.2.1: true"
# One trailing dot is dropped from an address too: the name 192.0.2.1 is no
# address, and 198.51.100.7. is one.
cert dns-ip dns-ip.example.com "DNS:192.0.2.1,IP:198.51.100.7"
covered dns-ip "192.0.2.1: false" "192.0.2.1.: false" "198.51.100.7: true" "198.51.100.7.: true"
cert uri cn.example.com "URI:https://www.example.com/,email:hostmaster@example.com"
covered uri "www.example.com: false" "example.com: false" "cn.example.com: false"
# GeneralizedTime's last second, by -not_after, which openssl has from 3.4.
if "$openssl" req -help 2>&1 | grep -q -- '-not_after'; then
    cert far far.example.com "DNS:far.example.com" "-not_after 99991231235959Z"
    out=$("$work/covers" "$work/far.crt" "$work/far.key" 2>&1 || :)
    printf '%s\n' "$out" | grep -qxF "not_after: 253402300799" && pass "not_after: 9999-12-31T23:59:59Z" ||
        fail "not_after: 9999-12-31T23:59:59Z, got: $out"
else
    echo "  SKIP not_after of 9999-12-31: $("$openssl" version) has no req -not_after"
fi
end=$("$openssl" x509 -in "$work/ip.crt" -noout -enddate | sed 's/^notAfter=//')
out=$("$work/covers" "$work/ip.crt" "$work/ip.key" 2>&1 || :)
want=$(date -u -d "$end" +%s 2>/dev/null || LC_ALL=C date -u -j -f '%b %e %T %Y %Z' "$end" +%s)
printf '%s\n' "$out" | grep -qxF "not_after: $want" && pass "not_after: $want, openssl's $end" ||
    fail "not_after: openssl says $want ($end), got: $out"

echo
if [ $fails -gt 0 ]; then
    echo "test-crypto.sh: $fails failed"
    exit 1
fi
echo "test-crypto.sh: all passed"
