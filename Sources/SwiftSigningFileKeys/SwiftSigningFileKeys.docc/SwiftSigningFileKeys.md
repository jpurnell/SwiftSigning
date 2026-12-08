# ``SwiftSigningFileKeys``

Private signing keys on disk: one owner-only file per key.

## Overview

An ML-DSA private key is stored as its 32-byte seed and a P-384 key as its 48-byte raw scalar,
each in its own file named after the key's ID. The file mechanics (owner-only permissions,
atomic replace, refusal of symbolic links and of files other users can read, a cross-process
lock) come from SwiftSecureFileStore.

This module does not encrypt the files and links no cryptography library. It cannot check that
stored bytes belong to the key ID they are filed under: after loading, build the signer with
`SwiftSigningCrypto` and compare its key ID.

## Topics

### Storing keys

- ``FileKeyStore``
