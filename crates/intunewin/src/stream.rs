use std::io::{Cursor, Read, Seek, SeekFrom, Write};

use aes::cipher::{Block, BlockModeEncrypt, KeyIvInit, block_padding::Pkcs7};
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{EncryptionInfo, Error, MsiIdentity, detection_xml, valid_filename, valid_guid, valid_text};

/// Maximum MSI size accepted by the streaming writer.
pub const MAX_STREAM_MSI_BYTES: u64 = 512 * 1024 * 1024;
const BUFFER_BYTES: usize = 64 * 1024;

/// Caller-owned streams for the temporary plaintext, temporary ciphertext, and final output.
pub struct StreamOutputs<'a, P, E, O> {
    pub plaintext_scratch: &'a mut P,
    pub encrypted_scratch: &'a mut E,
    pub output: &'a mut O,
}

/// Write an experimental package using separate, initially empty seekable scratch and output streams.
///
/// The caller must ensure the three streams refer to distinct private files, clean up every scratch
/// file and failed output, and publish the completed output atomically. The plaintext scratch
/// contains installer data. The expected hash must come from independently trusted evidence.
/// A successful result does not establish Microsoft support or Intune compatibility.
pub fn write_msi_streaming<R: Read, P: Read + Write + Seek, E: Read + Write + Seek, O: Write + Seek>(
    source: &mut R,
    source_size: u64,
    expected_sha256: &[u8; 32],
    setup_file: &str,
    identity: &MsiIdentity<'_>,
    streams: StreamOutputs<'_, P, E, O>,
    canceled: &dyn Fn() -> bool,
) -> Result<(), Error> {
    let StreamOutputs { plaintext_scratch, encrypted_scratch, output } = streams;
    if source_size > MAX_STREAM_MSI_BYTES {
        return Err(Error::StreamTooLarge);
    }
    if source_size < 8
        || !valid_filename(setup_file)
        || !valid_text(identity.display_name)
        || !valid_guid(identity.product_code)
        || !valid_text(identity.product_version)
        || identity.upgrade_code.is_some_and(|value| !valid_guid(value))
    {
        return Err(Error::InvalidMetadata);
    }
    check_canceled(canceled)?;
    ensure_empty(plaintext_scratch)?;
    ensure_empty(encrypted_scratch)?;
    ensure_empty(output)?;

    let mut signature = [0_u8; 8];
    source.read_exact(&mut signature)?;
    if signature != [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1] {
        return Err(Error::InvalidMetadata);
    }
    let mut input = HashingReader { input: Cursor::new(signature).chain(source), hash: Sha256::new(), canceled };
    let mut inner = craft_zip::SeekWriter::new(&mut *plaintext_scratch);
    let written = inner.add_stored(setup_file, &mut input, source_size);
    check_canceled(canceled)?;
    written?;
    inner.finish()?;
    if input.hash.finalize().as_slice() != expected_sha256 {
        return Err(Error::SourceChanged);
    }
    let plaintext_size = plaintext_scratch.seek(SeekFrom::End(0))?;
    plaintext_scratch.seek(SeekFrom::Start(0))?;

    let mut key = Zeroizing::new([0_u8; 32]);
    let mut mac_key = Zeroizing::new([0_u8; 32]);
    let mut iv = [0_u8; 16];
    getrandom::fill(&mut *key).map_err(|error| Error::Random(error.to_string()))?;
    getrandom::fill(&mut *mac_key).map_err(|error| Error::Random(error.to_string()))?;
    getrandom::fill(&mut iv).map_err(|error| Error::Random(error.to_string()))?;
    let mut cipher = cbc::Encryptor::<aes::Aes256>::new_from_slices(&*key, &iv).map_err(|_| Error::Crypto)?;
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(&*mac_key).map_err(|_| Error::Crypto)?;
    let mut digest = Sha256::new();
    mac.update(&iv);
    encrypted_scratch.write_all(&[0_u8; 32])?;
    encrypted_scratch.write_all(&iv)?;

    let mut buffer = Zeroizing::new([0_u8; BUFFER_BYTES]);
    let mut remaining = plaintext_size;
    while remaining >= 16 {
        check_canceled(canceled)?;
        let size = usize::try_from((remaining - remaining % 16).min(BUFFER_BYTES as u64)).map_err(|_| Error::StreamTooLarge)?;
        plaintext_scratch.read_exact(&mut buffer[..size])?;
        digest.update(&buffer[..size]);
        for chunk in buffer[..size].as_chunks_mut::<16>().0 {
            let mut block = Block::<cbc::Encryptor<aes::Aes256>>::default();
            block.copy_from_slice(chunk);
            cipher.encrypt_block(&mut block);
            chunk.copy_from_slice(&block);
        }
        mac.update(&buffer[..size]);
        encrypted_scratch.write_all(&buffer[..size])?;
        remaining -= size as u64;
    }
    check_canceled(canceled)?;
    let final_size = usize::try_from(remaining).map_err(|_| Error::StreamTooLarge)?;
    let mut final_block = Zeroizing::new([0_u8; 16]);
    plaintext_scratch.read_exact(&mut final_block[..final_size])?;
    digest.update(&final_block[..final_size]);
    let final_ciphertext = cipher.encrypt_padded::<Pkcs7>(&mut *final_block, final_size).map_err(|_| Error::Crypto)?;
    mac.update(final_ciphertext);
    encrypted_scratch.write_all(final_ciphertext)?;
    let mac = mac.finalize().into_bytes();
    let digest = digest.finalize();
    let encrypted_size = encrypted_scratch.seek(SeekFrom::End(0))?;
    encrypted_scratch.seek(SeekFrom::Start(0))?;
    encrypted_scratch.write_all(&mac)?;
    encrypted_scratch.seek(SeekFrom::Start(0))?;

    let xml = Zeroizing::new(detection_xml(
        identity,
        setup_file,
        usize::try_from(plaintext_size).map_err(|_| Error::StreamTooLarge)?,
        &EncryptionInfo { key: &*key, mac_key: &*mac_key, iv: &iv, mac: &mac, digest: &digest },
    ));
    let mut outer = craft_zip::SeekWriter::new(output);
    let mut encrypted = CancellableReader { input: encrypted_scratch, canceled };
    let written = outer.add_stored("IntuneWinPackage/Contents/IntunePackage.intunewin", &mut encrypted, encrypted_size);
    check_canceled(canceled)?;
    written?;
    outer.add_stored("IntuneWinPackage/Metadata/Detection.xml", &mut Cursor::new(xml.as_bytes()), xml.len() as u64)?;
    check_canceled(canceled)?;
    outer.finish()?;
    Ok(())
}

fn ensure_empty(stream: &mut impl Seek) -> Result<(), Error> {
    if stream.seek(SeekFrom::End(0))? != 0 {
        return Err(Error::InvalidMetadata);
    }
    stream.seek(SeekFrom::Start(0))?;
    Ok(())
}

fn check_canceled(canceled: &dyn Fn() -> bool) -> Result<(), Error> {
    if canceled() { Err(Error::Canceled) } else { Ok(()) }
}

struct HashingReader<'a, R> {
    input: R,
    hash: Sha256,
    canceled: &'a dyn Fn() -> bool,
}

impl<R: Read> Read for HashingReader<'_, R> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        if (self.canceled)() {
            return Err(std::io::Error::other("operation canceled"));
        }
        let size = self.input.read(buffer)?;
        self.hash.update(&buffer[..size]);
        Ok(size)
    }
}

struct CancellableReader<'a, R> {
    input: R,
    canceled: &'a dyn Fn() -> bool,
}

impl<R: Read> Read for CancellableReader<'_, R> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        if (self.canceled)() {
            return Err(std::io::Error::other("operation canceled"));
        }
        self.input.read(buffer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aes::cipher::BlockModeDecrypt;
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use std::cell::Cell;

    struct CancelOnWrite<'a> {
        inner: Cursor<Vec<u8>>,
        canceled: &'a Cell<bool>,
    }

    impl Read for CancelOnWrite<'_> {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            self.inner.read(buffer)
        }
    }

    impl Write for CancelOnWrite<'_> {
        fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
            self.canceled.set(true);
            self.inner.write(buffer)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            self.inner.flush()
        }
    }

    impl Seek for CancelOnWrite<'_> {
        fn seek(&mut self, position: SeekFrom) -> std::io::Result<u64> {
            self.inner.seek(position)
        }
    }

    fn identity() -> MsiIdentity<'static> {
        MsiIdentity {
            display_name: "Synthetic app",
            product_code: "{12345678-ABCD-1234-1234-123456789012}",
            product_version: "1.0",
            upgrade_code: None,
        }
    }

    #[test]
    fn streaming_verifier_preserves_source_io_errors() {
        struct Unreadable(Cursor<Vec<u8>>);
        impl Read for Unreadable {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, "denied"))
            }
        }
        impl Seek for Unreadable {
            fn seek(&mut self, position: SeekFrom) -> std::io::Result<u64> {
                self.0.seek(position)
            }
        }
        let error = crate::verify_streaming(&mut Unreadable(Cursor::new(vec![0; 32])), &mut Cursor::new(Vec::new()), &[0; 32], &|| false);
        assert!(matches!(error, Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::PermissionDenied));
    }

    #[test]
    fn streaming_output_passes_static_verification_for_varied_sizes() -> Result<(), Box<dyn std::error::Error>> {
        for size in [8, 15, 16, 17, 65536, 65553] {
            let mut input = vec![42; size];
            input[..8].copy_from_slice(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]);
            let hash: [u8; 32] = Sha256::digest(&input).into();
            let mut plain = tempfile::tempfile()?;
            let mut encrypted = tempfile::tempfile()?;
            let mut output = tempfile::tempfile()?;
            write_msi_streaming(
                &mut Cursor::new(&input),
                input.len() as u64,
                &hash,
                "test.msi",
                &identity(),
                StreamOutputs { plaintext_scratch: &mut plain, encrypted_scratch: &mut encrypted, output: &mut output },
                &|| false,
            )?;
            let limits = craft_zip::preflight::Limits { max_entries: 2, max_central_directory_bytes: 4096, max_name_bytes: 255 };
            assert_eq!(craft_zip::preflight::preflight_seekable(&mut output, limits)?.entries, 2);
            assert_eq!(craft_zip::preflight::preflight_seekable(&mut plain, limits)?.entries, 1);
            let verified = crate::verify_streaming(&mut output, &mut tempfile::tempfile()?, &hash, &|| false)?;
            assert_eq!(verified.msi_sha256, hash);
            assert_eq!(verified.msi_size, size);
            output.seek(SeekFrom::Start(0))?;
            let mut bytes = Vec::new();
            output.read_to_end(&mut bytes)?;
            let verified = crate::verify(&bytes)?;
            assert_eq!(verified.msi_size, size);
            assert_eq!(verified.msi_sha256, hash);
        }
        Ok(())
    }

    #[test]
    fn streaming_can_write_a_file_above_the_in_memory_limit() -> Result<(), Box<dyn std::error::Error>> {
        let mut input = vec![42; crate::MAX_MSI_BYTES + 1];
        input[..8].copy_from_slice(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]);
        let hash: [u8; 32] = Sha256::digest(&input).into();
        let mut plain = tempfile::tempfile()?;
        let mut encrypted = tempfile::tempfile()?;
        let mut output = tempfile::tempfile()?;
        write_msi_streaming(
            &mut Cursor::new(&input),
            input.len() as u64,
            &hash,
            "large.msi",
            &identity(),
            StreamOutputs { plaintext_scratch: &mut plain, encrypted_scratch: &mut encrypted, output: &mut output },
            &|| false,
        )?;
        let limits = craft_zip::preflight::Limits { max_entries: 2, max_central_directory_bytes: 4096, max_name_bytes: 255 };
        assert_eq!(craft_zip::preflight::preflight_seekable(&mut output, limits)?.entries, 2);
        assert_eq!(craft_zip::preflight::preflight_seekable(&mut plain, limits)?.entries, 1);
        let verified = crate::verify_streaming(&mut output, &mut tempfile::tempfile()?, &hash, &|| false)?;
        assert_eq!(verified.msi_sha256, hash);
        assert_eq!(verified.msi_size, input.len());
        assert!(matches!(crate::verify_streaming(&mut output, &mut tempfile::tempfile()?, &[0; 32], &|| false), Err(Error::SourceChanged)));
        assert!(matches!(crate::verify_streaming(&mut output, &mut tempfile::tempfile()?, &hash, &|| true), Err(Error::Canceled)));
        let checks = Cell::new(0);
        assert!(matches!(
            crate::verify_streaming(&mut output, &mut tempfile::tempfile()?, &hash, &|| {
                checks.set(checks.get() + 1);
                checks.get() > 5
            }),
            Err(Error::Canceled)
        ));
        let mut nonempty = Cursor::new(vec![1]);
        assert!(matches!(crate::verify_streaming(&mut output, &mut nonempty, &hash, &|| false), Err(Error::InvalidMetadata)));
        output.seek(SeekFrom::Start(0))?;
        let mut bytes = Vec::new();
        output.read_to_end(&mut bytes)?;
        assert!(crate::verify(&bytes).is_err());
        let mut tampered = bytes.clone();
        tampered[128] ^= 1;
        assert!(crate::verify_streaming(&mut Cursor::new(tampered), &mut tempfile::tempfile()?, &hash, &|| false).is_err());
        let limit = input.len() as u64 + 65536;
        let mut outer = craft_zip::Archive::open(&bytes, craft_zip::Limits { max_entries: 2, max_total_bytes: limit })?;
        let xml = outer.read("IntuneWinPackage/Metadata/Detection.xml", 32768)?.ok_or("missing metadata")?;
        let encrypted = outer.read("IntuneWinPackage/Contents/IntunePackage.intunewin", limit)?.ok_or("missing content")?;
        let root = craft_xml::parse(&xml)?;
        let info = root.child("EncryptionInfo").ok_or("missing encryption metadata")?;
        let decode =
            |name| -> Result<Vec<u8>, Box<dyn std::error::Error>> { Ok(STANDARD.decode(info.child_text(name).ok_or("missing field")?.as_bytes())?) };
        let key = decode("EncryptionKey")?;
        let mac_key = decode("MacKey")?;
        let iv = decode("InitializationVector")?;
        let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(&mac_key)?;
        mac.update(&encrypted[32..]);
        mac.verify_slice(&encrypted[..32])?;
        let mut ciphertext = encrypted[48..].to_vec();
        let plain = cbc::Decryptor::<aes::Aes256>::new_from_slices(&key, &iv)?.decrypt_padded::<Pkcs7>(&mut ciphertext)?;
        assert_eq!(Sha256::digest(plain).as_slice(), decode("FileDigest")?);
        let mut inner = craft_zip::Archive::open(plain, craft_zip::Limits { max_entries: 1, max_total_bytes: input.len() as u64 })?;
        let recovered = inner.read("large.msi", input.len() as u64)?.ok_or("missing MSI")?;
        assert_eq!(Sha256::digest(recovered).as_slice(), hash);
        Ok(())
    }

    #[test]
    fn streaming_rejects_mismatched_hash_length_nonempty_scratch_and_cancellation() -> Result<(), Box<dyn std::error::Error>> {
        let input = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1data";
        let hash: [u8; 32] = Sha256::digest(input).into();
        let mut plain = Cursor::new(Vec::new());
        let mut encrypted = Cursor::new(Vec::new());
        let mut output = Cursor::new(Vec::new());
        assert!(matches!(
            write_msi_streaming(
                &mut Cursor::new(input),
                MAX_STREAM_MSI_BYTES + 1,
                &hash,
                "test.msi",
                &identity(),
                StreamOutputs { plaintext_scratch: &mut plain, encrypted_scratch: &mut encrypted, output: &mut output },
                &|| false
            ),
            Err(Error::StreamTooLarge)
        ));
        assert!(matches!(
            write_msi_streaming(
                &mut Cursor::new(input),
                input.len() as u64,
                &[0; 32],
                "test.msi",
                &identity(),
                StreamOutputs { plaintext_scratch: &mut plain, encrypted_scratch: &mut encrypted, output: &mut output },
                &|| false
            ),
            Err(Error::SourceChanged)
        ));
        assert!(output.get_ref().is_empty());

        let mut plain = Cursor::new(Vec::new());
        assert!(
            write_msi_streaming(
                &mut Cursor::new(input),
                input.len() as u64 - 1,
                &hash,
                "test.msi",
                &identity(),
                StreamOutputs { plaintext_scratch: &mut plain, encrypted_scratch: &mut encrypted, output: &mut output },
                &|| false,
            )
            .is_err()
        );
        assert!(output.get_ref().is_empty());

        let mut plain = Cursor::new(vec![1]);
        assert!(matches!(
            write_msi_streaming(
                &mut Cursor::new(input),
                input.len() as u64,
                &hash,
                "test.msi",
                &identity(),
                StreamOutputs { plaintext_scratch: &mut plain, encrypted_scratch: &mut encrypted, output: &mut output },
                &|| false
            ),
            Err(Error::InvalidMetadata)
        ));

        let mut plain = Cursor::new(Vec::new());
        let calls = Cell::new(0);
        let canceled = || {
            calls.set(calls.get() + 1);
            calls.get() >= 3
        };
        assert!(matches!(
            write_msi_streaming(
                &mut Cursor::new(input),
                input.len() as u64,
                &hash,
                "test.msi",
                &identity(),
                StreamOutputs { plaintext_scratch: &mut plain, encrypted_scratch: &mut encrypted, output: &mut output },
                &canceled
            ),
            Err(Error::Canceled)
        ));
        assert!(output.get_ref().is_empty());
        Ok(())
    }

    #[test]
    fn cancellation_during_encryption_does_not_publish_output() {
        let input = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1data";
        let hash: [u8; 32] = Sha256::digest(input).into();
        let canceled = Cell::new(false);
        let mut plain = Cursor::new(Vec::new());
        let mut encrypted = CancelOnWrite { inner: Cursor::new(Vec::new()), canceled: &canceled };
        let mut output = Cursor::new(Vec::new());
        let result = write_msi_streaming(
            &mut Cursor::new(input),
            input.len() as u64,
            &hash,
            "test.msi",
            &identity(),
            StreamOutputs { plaintext_scratch: &mut plain, encrypted_scratch: &mut encrypted, output: &mut output },
            &|| canceled.get(),
        );
        assert!(matches!(result, Err(Error::Canceled)));
        assert!(output.get_ref().is_empty());
    }
}
