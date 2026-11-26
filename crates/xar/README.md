# craft-xar

Experimental read-only parsing of a narrow XAR subset used by macOS PKG files. The reader handles
version 1, SHA-1/SHA-256/SHA-512 TOC/member checksums, bounded directory nesting, regular files,
and stored or zlib-compressed members. It rejects links, unsupported encodings and checksum
algorithms. It bounds paths, entries, depth, TOC decompression and metadata reads, validates ranges
and duplicate paths, and never extracts to a filesystem or executes package content. To support
native product packages, up to two identical `name` elements are accepted for an entry; conflicting
or additional names are rejected.

Checksums detect inconsistent bytes; the archive's own metadata does not establish
authenticity. This crate does not validate signatures, Apple trust, notarization, installability,
scripts, or Intune compatibility. The caller must keep the seekable source unchanged while it is
open. This is not a general XAR or macOS PKG implementation.

The format layout was developed from the public
[XAR format description](https://en.wikipedia.org/wiki/Xar_(archiver)) and independently
compared with locally generated unsigned `pkgbuild` and `productbuild` test packages. No
implementation was copied.
