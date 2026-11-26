# craft-pkg

Experimental offline inspection of `PackageInfo` from the bounded XAR subset supported by
`craft-xar`. It reports declared package metadata and whether particular archive members are
present. `inspect_product` additionally observes immediate `<component>.pkg/PackageInfo` entries
when a `Distribution` member is present. It does not interpret Distribution choices, establish a
complete component inventory, or predict which components are installed. It does not execute or
unpack scripts or payloads.

The package's metadata and internal checksums are not authenticated. This crate does not
validate signatures, notarization, installability, payload paths, or Intune compatibility; missing
or unrecognized fields must not be filled in by inference. Excessively nested, linked, unsupported
compression or checksum variants are rejected by `craft-xar`.

The input must remain unchanged during inspection. Return values are untrusted vendor-controlled
data and may contain paths or other sensitive values; consumers decide what to display or redact.
