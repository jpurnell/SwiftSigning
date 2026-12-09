# JOSE known answers

Nothing in these files was made by this package or by swift-crypto.

| File | What it is | Source |
|---|---|---|
| `openssl_jose.json` | Compact JWS tokens signed with the OpenSSL command line: ES384 with a derived `kid`, ES384 with the key embedded as `jwk`, ES256 under a `kid` a counterparty would assign, ML-DSA-87 with no context string; the DER-encoded variants of the two ECDSA tokens, which must be refused; and the RFC 7638 thumbprints of the two elliptic-curve keys | `make-jose-fixtures.sh`, beside this file |
| `rfc9964_jose_examples.json` | The ML-DSA-65 and ML-DSA-87 examples of RFC 9964, Appendix A.1 (Figures 4 and 5): the public key, the `kid` (its RFC 7638 thumbprint with SHA-256) and the JWS. The seed is all zeros. The ML-DSA-44 example is left out: nothing here verifies ML-DSA-44 | https://www.rfc-editor.org/rfc/rfc9964.txt |

The tests also use, as text in `JOSESupport.swift`: the ES256 example of RFC 7515, Appendix A.3
(its JWS, and the key pair the RFC publishes with it), and the two ES384 tokens and the
thumbprint from swift-oauth's `ES384KnownAnswerTests`, which were signed with OpenSSL.

## Remaking `openssl_jose.json`

```sh
mkdir scratch && cd scratch
sh ../make-jose-fixtures.sh        # OpenSSL 3.5 or later (made with 4.1.0), and python3
cp openssl_jose.json ..
```

The script generates a new P-384 and a new P-256 key on each run, so the tokens change; the
tests read every value from the file. The ML-DSA-87 key comes from the seed `00..1f` and does not
change. The script has OpenSSL verify each signature it made, writes the file, and deletes the
private keys: only public keys and signatures are kept. No private key from this script is in the
repository.

What it does, per token:

1. Writes `BASE64URL(header) || '.' || BASE64URL(payload)` to a file.
2. ECDSA: `openssl dgst -sha384 -sign` (or `-sha256`) over that file gives a DER signature. The
   two integers are re-encoded at fixed width, R then S (RFC 7518, section 3.4), for the JWS; the
   DER bytes are kept as the variant that must be refused.
3. ML-DSA-87: `openssl pkeyutl -sign -pkeyopt deterministic:1`, with no `context-string`, so the
   FIPS 204 context is empty as RFC 9964 requires.
4. Key IDs are `openssl dgst -sha384` over the X9.63 point or the FIPS 204 public key;
   thumbprints are `openssl dgst -sha256` (and `-sha384`) over the canonical JWK text.

## The RFC 9964 file

Extracted from the RFC's text by unfolding the figures' wrapped lines and reading them as JSON.
The extraction checked, for each figure, that the `jws` matches `raw_to_be_signed` and
`raw_signature`, that `jwk.pub` matches `raw_public_key`, and that `kid` is the SHA-256 thumbprint
of `{"alg":…,"kty":"AKP","pub":…}`.
