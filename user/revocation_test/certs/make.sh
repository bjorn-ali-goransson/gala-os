#!/bin/sh
# Makes revocation_test's certificates and CRLs (test data, not secret)
# with the host's openssl (3.0 or later): run once in this directory and
# check the DER results in. Every certificate is valid
# 2025-01-01..2125-01-01, so the test's times are fixed; the keys are not
# kept (a new CRL means running it all again).
#
# The distribution points name the test's own HTTP server, which it runs
# on 127.0.0.1:8460; 8461 is the port nothing listens on. Four CAs,
# because crypt32 caches a fetched CRL per issuer: a case that must see
# the fetch itself needs an issuer whose CRL is not in the cache yet.
#
#   ca.cer         "gala revocation test CA" (ECDSA P-256), CA,
#                  keyCertSign + cRLSign
#     good.cer        serial 0x21, CDP http://127.0.0.1:8460/ca.crl, not
#                     listed by it
#     revoked.cer     serial 0x22, the same CDP, revoked (keyCompromise)
#     missing.cer     serial 0x23, CDP .../missing.crl, which the server
#                     answers 404
#     dead.cer        serial 0x24, CDP http://127.0.0.1:8461/ca.crl: no
#                     server listens there
#     stale.cer       serial 0x28, CDP .../stale.crl, whose nextUpdate is
#                     in the past
#     nocdp.cer       serial 0x29, no CRL distribution point at all, not
#                     listed by ca.crl
#     nolisted.cer    serial 0x2a, no distribution point either, and
#                     revoked by ca.crl (cessationOfOperation)
#     ca.crl          the CA's CRL (DER, v2, 2025..2125): 0x22 and 0x2a
#     stale.crl       the CA's CRL of 2020..2021 (out of date), empty
#   ca2.cer        "gala revocation test CA 2"
#     twodp.cer       serial 0x31, two distribution points: .../first.crl
#                     (404) and then .../ca2.crl
#     ca2.crl         empty, 2025..2125
#   ca3.cer        "gala revocation test CA 3"
#     twouri.cer      serial 0x41, one distribution point naming
#                     .../second.crl (404) and then .../ca3.crl
#     ca3.crl         empty, 2025..2125
#   ca4.cer        "gala revocation test CA 4"
#     ldap.cer        serial 0x51, one distribution point naming an
#                     ldap:// URL and then .../ca4.crl
#     ca4.crl         empty, 2025..2125
set -eu
cd "$(dirname "$0")"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
base=http://127.0.0.1:8460
dead=http://127.0.0.1:8461/ca.crl
cat > "$work/ext.cnf" <<X
[ca]
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
[leaf]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:localhost, IP:127.0.0.1
authorityKeyIdentifier = keyid
[good]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:localhost, IP:127.0.0.1
authorityKeyIdentifier = keyid
crlDistributionPoints = URI:$base/ca.crl
[missing]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:localhost, IP:127.0.0.1
authorityKeyIdentifier = keyid
crlDistributionPoints = URI:$base/missing.crl
[dead]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:localhost, IP:127.0.0.1
authorityKeyIdentifier = keyid
crlDistributionPoints = URI:$dead
[stale]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:localhost, IP:127.0.0.1
authorityKeyIdentifier = keyid
crlDistributionPoints = URI:$base/stale.crl
[twodp]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:localhost, IP:127.0.0.1
authorityKeyIdentifier = keyid
crlDistributionPoints = URI:$base/first.crl, URI:$base/ca2.crl
[twouri]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:localhost, IP:127.0.0.1
authorityKeyIdentifier = keyid
crlDistributionPoints = dp2uri
[dp2uri]
fullname = URI:$base/second.crl, URI:$base/ca3.crl
[ldap]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:localhost, IP:127.0.0.1
authorityKeyIdentifier = keyid
crlDistributionPoints = dpldap
[dpldap]
fullname = URI:ldap://127.0.0.1/CN=gala, URI:$base/ca4.crl
X
key() { openssl ecparam -name prime256v1 -genkey -noout -out "$work/$1.key" 2>/dev/null; }
# ca <name> <subject>: a self-signed CA and its openssl ca database.
ca() {
    key "$1"
    openssl req -x509 -new -key "$work/$1.key" -subj "/CN=$2" -days 36500 -extensions ca -config "$work/ext.cnf" -out "$work/$1.crt" 2>/dev/null
    openssl x509 -in "$work/$1.crt" -outform der -out "$1.cer"
    db="$work/db.$1"
    mkdir -p "$db"
    : > "$db/index.txt"
    echo 01 > "$db/crlnumber"
    cat > "$work/$1.cnf" <<X
[ca]
default_ca = test
[test]
dir = $db
database = $db/index.txt
new_certs_dir = $db
serial = $db/serial
crlnumber = $db/crlnumber
default_md = sha256
policy = any
copy_extensions = none
unique_subject = no
[any]
commonName = supplied
[crl]
authorityKeyIdentifier = keyid
X
}
# leaf <name> <issuer> <section> <serial>: a leaf of the issuer, CN=localhost.
leaf() {
    key "$1"
    openssl req -new -key "$work/$1.key" -subj "/CN=localhost" -out "$work/$1.csr" 2>/dev/null
    echo "$4" > "$work/db.$2/serial"
    openssl ca -batch -config "$work/$2.cnf" -cert "$work/$2.crt" -keyfile "$work/$2.key" -in "$work/$1.csr" -startdate 20250101000000Z -enddate 21250101000000Z -notext -extfile "$work/ext.cnf" -extensions "$3" -out "$work/$1.crt" 2>/dev/null
    openssl x509 -in "$work/$1.crt" -outform der -out "$1.cer"
}
# revoke <issuer> <name> <reason>
revoke() {
    openssl ca -config "$work/$1.cnf" -cert "$work/$1.crt" -keyfile "$work/$1.key" -revoke "$work/$2.crt" -crl_reason "$3" 2>/dev/null
}
# crl <issuer> <out> <lastUpdate> <nextUpdate>
crl() {
    openssl ca -gencrl -config "$work/$1.cnf" -cert "$work/$1.crt" -keyfile "$work/$1.key" -crlexts crl -crl_lastupdate "$3" -crl_nextupdate "$4" -out "$work/crl.pem" 2>/dev/null
    openssl crl -in "$work/crl.pem" -outform der -out "$2"
}
ca ca "gala revocation test CA"
leaf good ca good 21
leaf revoked ca good 22
leaf missing ca missing 23
leaf dead ca dead 24
leaf stale ca stale 28
leaf nocdp ca leaf 29
leaf nolisted ca leaf 2a
crl ca stale.crl 20200101000000Z 20210101000000Z
revoke ca revoked keyCompromise
revoke ca nolisted cessationOfOperation
crl ca ca.crl 20250101000000Z 21250101000000Z
ca ca2 "gala revocation test CA 2"
leaf twodp ca2 twodp 31
crl ca2 ca2.crl 20250101000000Z 21250101000000Z
ca ca3 "gala revocation test CA 3"
leaf twouri ca3 twouri 41
crl ca3 ca3.crl 20250101000000Z 21250101000000Z
ca ca4 "gala revocation test CA 4"
leaf ldap ca4 ldap 51
crl ca4 ca4.crl 20250101000000Z 21250101000000Z
