use std::io::{Read, Seek, SeekFrom, Write};

use aes::cipher::{Block, BlockModeDecrypt, KeyIvInit, block_padding::Pkcs7};
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{Error, MAX_STREAM_MSI_BYTES, ParsedMetadata, Verification, parse_metadata};

const CONTENT: &str = "IntuneWinPackage/Contents/IntunePackage.intunewin";
const METADATA: &str = "IntuneWinPackage/Metadata/Detection.xml";
const OVERHEAD: u64 = 128 * 1024;
const BUFFER: usize = 64 * 1024;

/// Verify an experimental package using an initially empty private plaintext scratch stream.
///
/// The package and scratch must be distinct, stable private files. The caller must delete scratch
/// on every outcome and compare the returned identity with independently trusted MSI evidence.
/// The expected payload hash must also come from independent evidence. The package's embedded MAC
/// key does not establish authenticity, Microsoft support, or Intune acceptance.
pub fn verify_streaming<R: Read + Seek, P: Read + Write + Seek>(
    package: &mut R,
    scratch: &mut P,
    expected_sha256: &[u8; 32],
    canceled: &dyn Fn() -> bool,
) -> Result<Verification, Error> {
    check_cancel(canceled)?;
    if scratch.seek(SeekFrom::End(0))? != 0 {
        return Err(Error::InvalidMetadata);
    }
    scratch.seek(SeekFrom::Start(0))?;
    if package.seek(SeekFrom::End(0))? > MAX_STREAM_MSI_BYTES + OVERHEAD {
        return Err(Error::StreamTooLarge);
    }
    let mut outer = open_archive(package, 2, MAX_STREAM_MSI_BYTES + OVERHEAD)?;
    if outer.len() != 2 {
        return Err(Error::InvalidPackage);
    }
    let mut content_index = None;
    let mut metadata_index = None;
    for index in 0..outer.len() {
        let entry = outer.by_index(index).map_err(zip_error)?;
        if entry.compression() != zip::CompressionMethod::Stored || entry.compressed_size() != entry.size() {
            return Err(Error::InvalidPackage);
        }
        match entry.name().map_err(zip_error)?.as_ref() {
            CONTENT if content_index.replace(index).is_none() => {}
            METADATA if metadata_index.replace(index).is_none() => {}
            _ => return Err(Error::InvalidPackage),
        }
    }
    let content_index = content_index.ok_or(Error::InvalidPackage)?;
    let metadata_index = metadata_index.ok_or(Error::InvalidPackage)?;
    let mut entry = outer.by_index(metadata_index).map_err(zip_error)?;
    if entry.size() > 32768 {
        return Err(Error::InvalidPackage);
    }
    let metadata_size = entry.size();
    let mut metadata = Zeroizing::new(Vec::new());
    (&mut entry).take(32769).read_to_end(&mut metadata)?;
    if metadata.len() as u64 != metadata_size {
        return Err(Error::InvalidPackage);
    }
    drop(entry);
    let ParsedMetadata {
        setup_file,
        display_name,
        product_code,
        product_version,
        upgrade_code,
        key,
        mac_key,
        iv,
        mac: expected_mac,
        digest,
        plain_size,
    } = parse_metadata(&metadata)?;
    if plain_size > MAX_STREAM_MSI_BYTES + 65536 {
        return Err(Error::InvalidPackage);
    }
    let mut encrypted = outer.by_index(content_index).map_err(zip_error)?;
    let size = encrypted.size();
    if !(64..=MAX_STREAM_MSI_BYTES + OVERHEAD).contains(&size) || (size - 48) % 16 != 0 {
        return Err(Error::InvalidPackage);
    }
    let mut header = [0_u8; 48];
    encrypted.read_exact(&mut header)?;
    if header[..32] != expected_mac || header[32..] != iv {
        return Err(Error::InvalidPackage);
    }
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(&mac_key).map_err(|_| Error::InvalidPackage)?;
    mac.update(&iv);
    let mut buffer = Zeroizing::new([0_u8; BUFFER]);
    let mut remaining = size - 48;
    while remaining > 0 {
        check_cancel(canceled)?;
        let amount = usize::try_from(remaining.min(BUFFER as u64)).map_err(|_| Error::StreamTooLarge)?;
        encrypted.read_exact(&mut buffer[..amount])?;
        mac.update(&buffer[..amount]);
        remaining -= amount as u64;
    }
    require_eof(&mut encrypted)?;
    mac.verify_slice(&expected_mac).map_err(|_| Error::InvalidPackage)?;
    drop(encrypted);

    let mut encrypted = outer.by_index(content_index).map_err(zip_error)?;
    let mut second_header = [0_u8; 48];
    encrypted.read_exact(&mut second_header)?;
    if second_header != header {
        return Err(Error::InvalidPackage);
    }
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(&mac_key).map_err(|_| Error::InvalidPackage)?;
    mac.update(&iv);
    let mut cipher = cbc::Decryptor::<aes::Aes256>::new_from_slices(&key, &iv).map_err(|_| Error::InvalidPackage)?;
    let mut sha = Sha256::new();
    let mut remaining = size - 48;
    while remaining > 16 {
        check_cancel(canceled)?;
        let amount = usize::try_from((remaining - 16).min(BUFFER as u64)).map_err(|_| Error::StreamTooLarge)?;
        encrypted.read_exact(&mut buffer[..amount])?;
        mac.update(&buffer[..amount]);
        for chunk in buffer[..amount].as_chunks_mut::<16>().0 {
            let mut block = Block::<cbc::Decryptor<aes::Aes256>>::default();
            block.copy_from_slice(chunk);
            cipher.decrypt_block(&mut block);
            chunk.copy_from_slice(&block);
        }
        sha.update(&buffer[..amount]);
        scratch.write_all(&buffer[..amount])?;
        remaining -= amount as u64;
    }
    check_cancel(canceled)?;
    let mut last = Zeroizing::new([0_u8; 16]);
    encrypted.read_exact(&mut *last)?;
    mac.update(&*last);
    require_eof(&mut encrypted)?;
    mac.verify_slice(&expected_mac).map_err(|_| Error::InvalidPackage)?;
    let last = cipher.decrypt_padded::<Pkcs7>(&mut *last).map_err(|_| Error::InvalidPackage)?;
    sha.update(last);
    scratch.write_all(last)?;
    if scratch.seek(SeekFrom::End(0))? != plain_size || sha.finalize().as_slice() != digest {
        return Err(Error::InvalidPackage);
    }
    drop(encrypted);
    drop(outer);
    let mut inner = open_archive(scratch, 1, MAX_STREAM_MSI_BYTES)?;
    if inner.len() != 1 {
        return Err(Error::InvalidPackage);
    }
    let mut msi = inner.by_index(0).map_err(zip_error)?;
    if msi.name().map_err(zip_error)?.as_ref() != setup_file
        || msi.compression() != zip::CompressionMethod::Stored
        || msi.size() > MAX_STREAM_MSI_BYTES
        || msi.compressed_size() != msi.size()
        || msi.size() < 8
    {
        return Err(Error::InvalidPackage);
    }
    let msi_size = usize::try_from(msi.size()).map_err(|_| Error::StreamTooLarge)?;
    let mut signature = [0_u8; 8];
    msi.read_exact(&mut signature)?;
    if signature != [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1] {
        return Err(Error::InvalidPackage);
    }
    let mut sha = Sha256::new();
    sha.update(signature);
    let mut remaining = msi.size() - 8;
    while remaining > 0 {
        check_cancel(canceled)?;
        let amount = usize::try_from(remaining.min(BUFFER as u64)).map_err(|_| Error::StreamTooLarge)?;
        msi.read_exact(&mut buffer[..amount])?;
        sha.update(&buffer[..amount]);
        remaining -= amount as u64;
    }
    require_eof(&mut msi)?;
    let msi_sha256: [u8; 32] = sha.finalize().into();
    if &msi_sha256 != expected_sha256 {
        return Err(Error::SourceChanged);
    }
    Ok(Verification { setup_file, msi_size, msi_sha256, display_name, product_code, product_version, upgrade_code })
}

fn open_archive<R: Read + Seek>(reader: &mut R, entries: usize, total: u64) -> Result<zip::ZipArchive<&mut R>, Error> {
    craft_zip::preflight::preflight_seekable(
        reader,
        craft_zip::preflight::Limits { max_entries: entries as u64, max_central_directory_bytes: 4096, max_name_bytes: 255 },
    )
    .map_err(|error| match error {
        craft_zip::preflight::SeekError::Io(error) => Error::Io(error),
        craft_zip::preflight::SeekError::Structure(_) => Error::InvalidPackage,
    })?;
    let config = zip::read::Config { archive_offset: zip::read::ArchiveOffset::Known(0) };
    let mut archive = zip::ZipArchive::with_config(config, reader).map_err(zip_error)?;
    craft_zip::inspect_seekable(&mut archive, entries, total).map_err(|error| match error {
        craft_zip::InspectError::Zip(error) => zip_error(error),
        _ => Error::InvalidPackage,
    })?;
    Ok(archive)
}

fn zip_error(error: zip::result::ZipError) -> Error {
    match error {
        zip::result::ZipError::Io(error) => Error::Io(error),
        _ => Error::InvalidPackage,
    }
}

fn check_cancel(canceled: &dyn Fn() -> bool) -> Result<(), Error> {
    if canceled() { Err(Error::Canceled) } else { Ok(()) }
}

fn require_eof(reader: &mut impl Read) -> Result<(), Error> {
    if reader.read(&mut [0_u8; 1])? != 0 {
        return Err(Error::InvalidPackage);
    }
    Ok(())
}
