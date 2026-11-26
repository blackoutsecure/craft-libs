# craft-intunewin

Experimental in-memory writer for a single MSI in an `.intunewin`-shaped archive. This is not
Microsoft's Content Prep Tool, is not endorsed by Microsoft, and has not been tested with an Intune
tenant or a Windows installer runner. Microsoft documents its own tool as the supported preparation
path. Do not use this crate to claim an artifact is Intune-ready.

The caller supplies the MSI bytes and verified identity; this crate does not inspect or run
installers, determine installation behavior, validate signatures, publish, or access a network.
`write_msi` and `verify` are bounded in-memory APIs limited to 16 MiB MSI input.
`write_msi_streaming` accepts an MSI of up to 512 MiB using caller-owned seekable scratch and
output streams, verifies the source against an independently supplied SHA-256, and supports
cooperative cancellation. The caller must supply distinct, initially empty private files, bound
blocking input, clean up scratch and failed output on all paths, and atomically publish success.
The plaintext scratch holds installer data. `verify_streaming` independently checks a package with
up to 512 MiB of MSI content using a caller-owned private plaintext scratch stream. It accepts
only classic ZIP with stored entries, checks the MAC before decrypting, repeats the MAC while
decrypting, validates the plaintext digest, and compares the MSI hash with independently trusted
evidence. The caller must provide distinct, stable private package and initially empty scratch
files, delete scratch on every outcome, and independently compare returned metadata. Cancellation
is cooperative and cannot interrupt a blocking read or write.
The output contains encryption keys and must be treated as sensitive installer content, not
encrypted storage.
Setup filenames are restricted to ASCII letters, digits, dot, underscore and hyphen and reject
Windows device names. The caller must independently verify that the supplied MSI metadata matches
the source; only its compound-file signature is checked here.
`verify` checks this writer's archive structure, decryption, MAC, digest, and payload hash without
executing it. Compare the returned payload hash and MSI identity with independently trusted
evidence: the archive includes its own MAC key, so internal integrity is not authenticity or proof
of tenant acceptance.

The ProfileVersion1 encryption construction follows the published
[Microsoft Graph encryption resource](https://learn.microsoft.com/en-us/graph/api/resources/intune-apps-fileencryptioninfo?view=graph-rest-1.0)
and the behavior described by Microsoft's public
[LOB encryption sample](https://github.com/microsoft/Intune-PowerShell-SDK/blob/67641ce51259bc8e94d1863086ec2801d4a3fea4/Samples/Apps/UploadLobApp.psm1).
The outer container and metadata are based on public format descriptions, not an official
IntuneWin specification. Format details and MSI field requirements remain unverified.

The generated archive intentionally identifies its generator as `craft-intunewin`, not the
Microsoft executable. Outputs use random keys and are not byte-deterministic. The embedded ZIP
uses the shared deterministic ZIP writer; that does not make the final encrypted archive stable.
