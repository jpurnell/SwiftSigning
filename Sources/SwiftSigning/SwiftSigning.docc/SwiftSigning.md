# ``SwiftSigning``

The signing seam: the algorithm, the key and the format version are data, so changing any of them is a change in one place.

## Overview

This module is the vocabulary. It depends on Foundation only, so a package that merely names an
algorithm, or carries a signed value on the wire or in a database row, does not link a
cryptography library.

See `SwiftSigning-project/plans/proposals/SwiftSigning.md` for the design this implements.

## Topics

### Algorithms

- ``SignatureAlgorithm``
