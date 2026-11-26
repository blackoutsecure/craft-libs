# craft-udif

Experimental, read-only observation of a UDIF trailer, bounded XML property list and block-map
structure. `inspect` reports declared run-type codes after checking table lengths, terminators and
logical sector bounds; it does not validate stored run ranges or segment layout.

`Image` offers bounded, cancellable sector reads for a single-segment subset with raw, zlib and
zero-filled runs. It checks logical ranges and the bounds and mutual overlap of raw/zlib stored
ranges, and refuses unknown run types, gaps and oversized runs.
The caller must keep the seekable input unchanged and enforce any I/O deadline; cancellation
cannot interrupt a blocking read.

`Image::verify_crc32` separately checks the master CRC and each supported block-map CRC, with a
caller-selected byte budget and cancellation. It skips runs marked ignored, and fails on unsupported
checksums or non-ignored run types. CRC-32 detects some accidental or deliberate changes but is
not authentication; an attacker can replace both data and checksums. It does not check the
data-fork checksum or signatures. Sector reads do not invoke this verification automatically.

`Image::bounded_reader` provides a `Read`/`Seek` view limited to a chosen sector range, a returned
byte budget, a deadline and a cancellation callback. Its checks are cooperative and do not bound
allocations or computation inside a downstream filesystem parser. The deadline cannot interrupt
blocking I/O, including the initial image indexing performed before the view is created.

Neither API accesses a filesystem, mounts an image or inspects an application. Successful parsing
or reading is **not** proof of image integrity, signature trust, notarization, installability, or
Intune compatibility.

The implementation was independently written using the public layout descriptions at
[OmniViewer](https://omniviewer.org/s/dmg/inside-a-dmg-the-koly-trailer-and-block-maps.html)
and [Jonathan Levin's format description](http://newosxbook.com/DMG.html), and tested against
unsigned local `hdiutil` fixtures. It does not copy their implementations.
