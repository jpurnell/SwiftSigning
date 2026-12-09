#!/bin/sh
# Makes the OpenSSL known answers for the JOSE tests. Run in an empty directory. OpenSSL 3.5 or later.
set -eu
b64u() { openssl base64 -A | tr '+/' '-_' | tr -d '='; }
# DER ECDSA-Sig-Value -> fixed-width R || S (RFC 7518, section 3.4). $1 = file, $2 = coordinate bytes.
raw_rs() { python3 -I -c '
import sys
d = open(sys.argv[1], "rb").read(); n = int(sys.argv[2])
assert d[0] == 0x30
i = 2 if d[1] < 0x80 else 2 + (d[1] & 0x7f)
out = b""
for _ in range(2):
    assert d[i] == 0x02; l = d[i + 1]; v = d[i + 2:i + 2 + l]; i += 2 + l
    out += int.from_bytes(v, "big").to_bytes(n, "big")
sys.stdout.buffer.write(out)' "$1" "$2"; }
point() { openssl pkey -in "$1" -pubout -outform DER | tail -c "$2"; }   # the last bytes of the SubjectPublicKeyInfo
jsonstring() { python3 -I -c 'import json,sys; print(json.dumps(sys.stdin.read()))'; }
tp() { printf '%s' "$1" | openssl dgst "-$2" -binary | b64u; }           # RFC 7638 over the canonical JWK

# --- P-384 ---
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out p384.pem 2>/dev/null
point p384.pem 97 > p384.x963                                            # X9.63 uncompressed: 0x04, X, Y
KID384="es384:$(openssl dgst -sha384 -r p384.x963 | cut -d' ' -f1)"
X=$(tail -c 96 p384.x963 | head -c 48 | b64u); Y=$(tail -c 48 p384.x963 | b64u)
JWK384="{\"crv\":\"P-384\",\"kty\":\"EC\",\"x\":\"$X\",\"y\":\"$Y\"}"
sign384() { # $1 header, $2 payload, $3 name
  printf '%s.%s' "$(printf '%s' "$1" | b64u)" "$(printf '%s' "$2" | b64u)" > "$3.input"
  openssl dgst -sha384 -sign p384.pem -out "$3.der" "$3.input"
  raw_rs "$3.der" 48 > "$3.raw"
  printf '%s.%s' "$(cat "$3.input")" "$(b64u < "$3.raw")" > "$3.jws"
  printf '%s.%s' "$(cat "$3.input")" "$(b64u < "$3.der")" > "$3.der.jws"
}
sign384 "{\"alg\":\"ES384\",\"typ\":\"JWT\",\"kid\":\"$KID384\"}" '{"iss":"joe","exp":1300819380}' es384_kid
sign384 "{\"alg\":\"ES384\",\"typ\":\"dpop+jwt\",\"jwk\":$JWK384}" '{"htm":"POST","htu":"https://server.example.com/token","iat":1562262616,"jti":"-BwC3ESc6acc2lTc"}' es384_jwk

# --- P-256: the shape of a push provider token, whose `kid` the provider assigns ---
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out p256.pem 2>/dev/null
point p256.pem 65 > p256.x963
KID256="es256:$(openssl dgst -sha384 -r p256.x963 | cut -d' ' -f1)"
X2=$(tail -c 64 p256.x963 | head -c 32 | b64u); Y2=$(tail -c 32 p256.x963 | b64u)
JWK256="{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"$X2\",\"y\":\"$Y2\"}"
printf '%s.%s' "$(printf '%s' '{"alg":"ES256","kid":"ABC123DEFG"}' | b64u)" "$(printf '%s' '{"iss":"DEF123GHIJ","iat":1437179036}' | b64u)" > es256_kid.input
openssl dgst -sha256 -sign p256.pem -out es256_kid.der es256_kid.input
raw_rs es256_kid.der 32 > es256_kid.raw
printf '%s.%s' "$(cat es256_kid.input)" "$(b64u < es256_kid.raw)" > es256_kid.jws
printf '%s.%s' "$(cat es256_kid.input)" "$(b64u < es256_kid.der)" > es256_kid.der.jws

# --- ML-DSA-87 from the seed 00..1f, no context string (RFC 9964, section 5), deterministic ---
openssl genpkey -algorithm ML-DSA-87 -pkeyopt hexseed:000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f -out mldsa87.pem
point mldsa87.pem 2592 > mldsa87.pub                                     # the FIPS 204 encoding
KID87="mldsa87:$(openssl dgst -sha384 -r mldsa87.pub | cut -d' ' -f1)"
HEADER87="{\"alg\":\"ML-DSA-87\",\"kid\":\"$KID87\"}"
printf '%s.%s' "$(printf '%s' "$HEADER87" | b64u)" "$(printf '%s' '{"iss":"joe","exp":1300819380}' | b64u)" > mldsa87_kid.input
openssl pkeyutl -sign -inkey mldsa87.pem -in mldsa87_kid.input -out mldsa87_kid.sig -pkeyopt deterministic:1
printf '%s.%s' "$(cat mldsa87_kid.input)" "$(b64u < mldsa87_kid.sig)" > mldsa87_kid.jws

cat > openssl_jose.json <<EOF
{
 "source": "OpenSSL command line; see README-jose.md beside this file. The private keys were deleted.",
 "p384": {
  "x963Hex": "$(xxd -p -c 256 p384.x963)",
  "keyID": "$KID384",
  "jwk": $(printf '%s' "$JWK384" | jsonstring),
  "thumbprintSHA256": "$(tp "$JWK384" sha256)",
  "thumbprintSHA384": "$(tp "$JWK384" sha384)",
  "withKeyID": "$(cat es384_kid.jws)",
  "withKeyIDButDER": "$(cat es384_kid.der.jws)",
  "withEmbeddedKey": "$(cat es384_jwk.jws)"
 },
 "p256": {
  "x963Hex": "$(xxd -p -c 256 p256.x963)",
  "keyID": "$KID256",
  "jwk": $(printf '%s' "$JWK256" | jsonstring),
  "thumbprintSHA256": "$(tp "$JWK256" sha256)",
  "dictatedKeyIdentifier": "ABC123DEFG",
  "withDictatedKeyID": "$(cat es256_kid.jws)",
  "withDictatedKeyIDButDER": "$(cat es256_kid.der.jws)"
 },
 "mldsa87": {
  "seedHex": "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
  "keyID": "$KID87",
  "withKeyID": "$(cat mldsa87_kid.jws)"
 }
}
EOF
# OpenSSL checks its own work before the keys go.
openssl dgst -sha384 -verify p384.pem -signature es384_kid.der es384_kid.input
openssl dgst -sha384 -verify p384.pem -signature es384_jwk.der es384_jwk.input
openssl dgst -sha256 -verify p256.pem -signature es256_kid.der es256_kid.input
openssl pkeyutl -verify -inkey mldsa87.pem -in mldsa87_kid.input -sigfile mldsa87_kid.sig
rm p384.pem p256.pem mldsa87.pem
