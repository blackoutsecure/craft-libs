#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::unimplemented, clippy::todo, clippy::unreachable)]

//! Experimental, bounded single-MSI IntuneWin-shaped writer.
//!
//! No Intune compatibility or Microsoft support is claimed. See the crate README.

use aes::cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyIvInit, block_padding::Pkcs7};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

mod stream;
pub use stream::{MAX_STREAM_MSI_BYTES, StreamOutputs, write_msi_streaming};
mod verify_stream;
pub use verify_stream::verify_streaming;

/// Maximum input size for the in-memory writer.
pub const MAX_MSI_BYTES: usize = 16 * 1024 * 1024;
const MAX_METADATA_BYTES: usize = 1024;
const MAX_PACKAGE_BYTES: usize = MAX_MSI_BYTES + 64 * 1024;

/// Identity supplied by the caller; this crate does not inspect the MSI.
pub struct MsiIdentity<'a> {
    pub display_name: &'a str,
    pub product_code: &'a str,
    pub product_version: &'a str,
    pub upgrade_code: Option<&'a str>,
}

/// Why an experimental package was not written.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("MSI exceeds the {MAX_MSI_BYTES}-byte in-memory limit")]
    TooLarge,
    #[error("MSI exceeds the {MAX_STREAM_MSI_BYTES}-byte streaming limit")]
    StreamTooLarge,
    #[error("invalid setup filename or MSI metadata")]
    InvalidMetadata,
    #[error("secure random generation failed: {0}")]
    Random(String),
    #[error("cryptographic operation failed")]
    Crypto,
    #[error("ZIP operation failed: {0}")]
    Zip(#[from] craft_zip::Error),
    #[error("package structure or integrity check failed")]
    InvalidPackage,
    #[error("I/O operation failed: {0}")]
    Io(#[from] std::io::Error),
    #[error("MSI content does not match the independently supplied SHA-256")]
    SourceChanged,
    #[error("operation canceled")]
    Canceled,
}

/// Static verification result. Compare the payload and metadata with independently trusted evidence.
pub struct Verification {
    pub setup_file: String,
    pub msi_size: usize,
    pub msi_sha256: [u8; 32],
    pub display_name: String,
    pub product_code: String,
    pub product_version: String,
    pub upgrade_code: Option<String>,
}

/// Create an experimental package in memory. The caller must handle its bytes as sensitive data.
pub fn write_msi(msi: &[u8], setup_file: &str, identity: &MsiIdentity<'_>) -> Result<Vec<u8>, Error> {
    if msi.len() > MAX_MSI_BYTES {
        return Err(Error::TooLarge);
    }
    if !msi.starts_with(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1])
        || !valid_filename(setup_file)
        || !valid_text(identity.display_name)
        || !valid_guid(identity.product_code)
        || !valid_text(identity.product_version)
        || identity.upgrade_code.is_some_and(|s| !valid_guid(s))
    {
        return Err(Error::InvalidMetadata);
    }

    let mut inner = craft_zip::Writer::new();
    inner.add(setup_file, msi, craft_zip::Compression::Stored)?;
    let plaintext = Zeroizing::new(inner.finish()?);

    let mut key = Zeroizing::new([0_u8; 32]);
    let mut mac_key = Zeroizing::new([0_u8; 32]);
    let mut iv = [0_u8; 16];
    getrandom::fill(&mut *key).map_err(|error| Error::Random(error.to_string()))?;
    getrandom::fill(&mut *mac_key).map_err(|error| Error::Random(error.to_string()))?;
    getrandom::fill(&mut iv).map_err(|error| Error::Random(error.to_string()))?;

    let digest = Sha256::digest(&*plaintext);
    let mut padded = Zeroizing::new(vec![0_u8; plaintext.len().checked_add(16).ok_or(Error::TooLarge)?]);
    padded[..plaintext.len()].copy_from_slice(&plaintext);
    let ciphertext = cbc::Encryptor::<aes::Aes256>::new_from_slices(&*key, &iv)
        .map_err(|_| Error::Crypto)?
        .encrypt_padded::<Pkcs7>(&mut padded, plaintext.len())
        .map_err(|_| Error::Crypto)?;

    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(&*mac_key).map_err(|_| Error::Crypto)?;
    mac.update(&iv);
    mac.update(ciphertext);
    let mac = mac.finalize().into_bytes();

    let mut encrypted = Vec::with_capacity(mac.len() + iv.len() + ciphertext.len());
    encrypted.extend_from_slice(&mac);
    encrypted.extend_from_slice(&iv);
    encrypted.extend_from_slice(ciphertext);

    let xml = Zeroizing::new(detection_xml(
        identity,
        setup_file,
        plaintext.len(),
        &EncryptionInfo { key: &*key, mac_key: &*mac_key, iv: &iv, mac: &mac, digest: &digest },
    ));

    let mut outer = craft_zip::Writer::new();
    outer.add("IntuneWinPackage/Contents/IntunePackage.intunewin", &encrypted, craft_zip::Compression::Stored)?;
    outer.add("IntuneWinPackage/Metadata/Detection.xml", xml.as_bytes(), craft_zip::Compression::Stored)?;
    outer.finish().map_err(Error::from)
}

struct EncryptionInfo<'a> {
    key: &'a [u8],
    mac_key: &'a [u8],
    iv: &'a [u8],
    mac: &'a [u8],
    digest: &'a [u8],
}

fn detection_xml(identity: &MsiIdentity<'_>, setup_file: &str, plaintext_size: usize, encryption: &EncryptionInfo<'_>) -> String {
    let mut xml = craft_xml::Writer::new();
    xml.tag("ApplicationInfo").attr("ToolVersion", "craft-intunewin-0.1.0").open();
    xml.leaf("Name", &[], identity.display_name);
    xml.leaf("UnencryptedContentSize", &[], &plaintext_size.to_string());
    xml.leaf("FileName", &[], "IntunePackage.intunewin");
    xml.leaf("SetupFile", &[], setup_file);
    xml.tag("EncryptionInfo").open();
    xml.leaf("EncryptionKey", &[], &STANDARD.encode(encryption.key));
    xml.leaf("MacKey", &[], &STANDARD.encode(encryption.mac_key));
    xml.leaf("InitializationVector", &[], &STANDARD.encode(encryption.iv));
    xml.leaf("Mac", &[], &STANDARD.encode(encryption.mac));
    xml.leaf("ProfileIdentifier", &[], "ProfileVersion1");
    xml.leaf("FileDigest", &[], &STANDARD.encode(encryption.digest));
    xml.leaf("FileDigestAlgorithm", &[], "SHA256");
    xml.close();
    xml.tag("MsiInfo").open();
    xml.leaf("MsiProductCode", &[], identity.product_code);
    xml.leaf("MsiProductVersion", &[], identity.product_version);
    if let Some(upgrade_code) = identity.upgrade_code {
        xml.leaf("MsiUpgradeCode", &[], upgrade_code);
    }
    xml.close();
    xml.close();

    xml.finish()
}

fn valid_text(value: &str) -> bool {
    !value.trim().is_empty() && value.len() <= MAX_METADATA_BYTES && value.chars().all(|c| !c.is_control() && c != '\u{fffe}' && c != '\u{ffff}')
}

fn valid_filename(value: &str) -> bool {
    valid_text(value)
        && value.len() <= 255
        && value != "."
        && value != ".."
        && !value.ends_with(['.', ' '])
        && value.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
        && !reserved_windows_name(value)
        && value.to_ascii_lowercase().ends_with(".msi")
}

fn reserved_windows_name(value: &str) -> bool {
    let stem = value.split('.').next().unwrap_or_default().to_ascii_uppercase();
    matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || (stem.len() == 4
            && (stem.starts_with("COM") || stem.starts_with("LPT"))
            && stem.as_bytes().last().is_some_and(|byte| matches!(byte, b'1'..=b'9')))
}

fn valid_guid(value: &str) -> bool {
    value
        .strip_prefix('{')
        .and_then(|value| value.strip_suffix('}'))
        .is_some_and(|inner| uuid::Uuid::parse_str(inner).is_ok_and(|guid| guid.hyphenated().to_string().to_ascii_uppercase() == inner))
}

/// Verify this crate's experimental output without running an installer.
///
/// The package contains its own MAC key, so a valid MAC is not proof of authenticity.
pub fn verify(package: &[u8]) -> Result<Verification, Error> {
    if package.len() > MAX_PACKAGE_BYTES {
        return Err(Error::TooLarge);
    }
    let limits = craft_zip::Limits { max_entries: 2, max_total_bytes: MAX_PACKAGE_BYTES as u64 };
    let mut outer = craft_zip::Archive::open(package, limits)?;
    if outer.len() != 2 || outer.has_duplicate_names() || outer.has_overlapping_files()? {
        return Err(Error::InvalidPackage);
    }
    let metadata = outer.read("IntuneWinPackage/Metadata/Detection.xml", 32768)?.ok_or(Error::InvalidPackage)?;
    let encrypted = outer.read("IntuneWinPackage/Contents/IntunePackage.intunewin", MAX_PACKAGE_BYTES as u64)?.ok_or(Error::InvalidPackage)?;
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
    let embedded_mac = encrypted.get(..32).ok_or(Error::InvalidPackage)?;
    let embedded_iv = encrypted.get(32..48).ok_or(Error::InvalidPackage)?;
    let ciphertext = encrypted.get(48..).ok_or(Error::InvalidPackage)?;
    if embedded_mac != expected_mac || embedded_iv != iv || ciphertext.is_empty() || ciphertext.len() % 16 != 0 {
        return Err(Error::InvalidPackage);
    }
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(&mac_key).map_err(|_| Error::InvalidPackage)?;
    mac.update(embedded_iv);
    mac.update(ciphertext);
    mac.verify_slice(&expected_mac).map_err(|_| Error::InvalidPackage)?;
    let mut plaintext = Zeroizing::new(ciphertext.to_vec());
    let plain = cbc::Decryptor::<aes::Aes256>::new_from_slices(&key, &iv)
        .map_err(|_| Error::InvalidPackage)?
        .decrypt_padded::<Pkcs7>(&mut plaintext)
        .map_err(|_| Error::InvalidPackage)?;
    if Sha256::digest(plain).as_slice() != digest || plain_size != plain.len() as u64 {
        return Err(Error::InvalidPackage);
    }
    let mut inner = craft_zip::Archive::open(plain, craft_zip::Limits { max_entries: 1, max_total_bytes: MAX_MSI_BYTES as u64 })?;
    if inner.len() != 1 || inner.has_duplicate_names() || inner.has_overlapping_files()? {
        return Err(Error::InvalidPackage);
    }
    let msi = Zeroizing::new(inner.read(&setup_file, MAX_MSI_BYTES as u64)?.ok_or(Error::InvalidPackage)?);
    if !msi.starts_with(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]) {
        return Err(Error::InvalidPackage);
    }
    Ok(Verification {
        setup_file,
        msi_size: msi.len(),
        msi_sha256: Sha256::digest(&*msi).into(),
        display_name,
        product_code,
        product_version,
        upgrade_code,
    })
}

struct ParsedMetadata {
    setup_file: String,
    display_name: String,
    product_code: String,
    product_version: String,
    upgrade_code: Option<String>,
    key: Zeroizing<Vec<u8>>,
    mac_key: Zeroizing<Vec<u8>>,
    iv: Vec<u8>,
    mac: Vec<u8>,
    digest: Vec<u8>,
    plain_size: u64,
}

fn parse_metadata(metadata: &[u8]) -> Result<ParsedMetadata, Error> {
    let xml = craft_xml::Options::default().strict().parse(metadata).map_err(|_| Error::InvalidPackage)?;
    if xml.name != "ApplicationInfo" || text(&xml, "FileName")? != "IntunePackage.intunewin" {
        return Err(Error::InvalidPackage);
    }
    let setup_file = text(&xml, "SetupFile")?;
    if !valid_filename(&setup_file) {
        return Err(Error::InvalidPackage);
    }
    let display_name = text(&xml, "Name")?;
    let identity = unique_child(&xml, "MsiInfo")?;
    let product_code = text(identity, "MsiProductCode")?;
    let product_version = text(identity, "MsiProductVersion")?;
    let upgrade_code = match identity.children("MsiUpgradeCode").count() {
        0 => None,
        1 => Some(text(identity, "MsiUpgradeCode")?),
        _ => return Err(Error::InvalidPackage),
    };
    if !valid_text(&display_name)
        || !valid_guid(&product_code)
        || !valid_text(&product_version)
        || upgrade_code.as_deref().is_some_and(|value| !valid_guid(value))
    {
        return Err(Error::InvalidPackage);
    }
    let info = unique_child(&xml, "EncryptionInfo")?;
    if text(info, "ProfileIdentifier")? != "ProfileVersion1" || text(info, "FileDigestAlgorithm")? != "SHA256" {
        return Err(Error::InvalidPackage);
    }
    let key = Zeroizing::new(decode(info, "EncryptionKey")?);
    let mac_key = Zeroizing::new(decode(info, "MacKey")?);
    let iv = decode(info, "InitializationVector")?;
    let expected_mac = decode(info, "Mac")?;
    let digest = decode(info, "FileDigest")?;
    let size_text = text(&xml, "UnencryptedContentSize")?;
    let plain_size = size_text.parse::<u64>().map_err(|_| Error::InvalidPackage)?;
    if key.len() != 32
        || mac_key.len() != 32
        || iv.len() != 16
        || expected_mac.len() != 32
        || digest.len() != 32
        || size_text != plain_size.to_string()
    {
        return Err(Error::InvalidPackage);
    }
    Ok(ParsedMetadata {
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
    })
}

fn unique_child<'a>(parent: &'a craft_xml::El, name: &'a str) -> Result<&'a craft_xml::El, Error> {
    let mut children = parent.children(name);
    let child = children.next().ok_or(Error::InvalidPackage)?;
    if children.next().is_some() {
        return Err(Error::InvalidPackage);
    }
    Ok(child)
}

fn text(parent: &craft_xml::El, name: &str) -> Result<String, Error> {
    let node = unique_child(parent, name)?;
    if node.elements().next().is_some() {
        return Err(Error::InvalidPackage);
    }
    Ok(node.text().into_owned())
}

fn decode(parent: &craft_xml::El, name: &str) -> Result<Vec<u8>, Error> {
    STANDARD.decode(text(parent, name)?).map_err(|_| Error::InvalidPackage)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn identity() -> MsiIdentity<'static> {
        MsiIdentity {
            display_name: "Test & App",
            product_code: "{12345678-ABCD-1234-1234-123456789012}",
            product_version: "1.2.3",
            upgrade_code: None,
        }
    }

    #[test]
    fn package_authenticates_and_recovers_the_original_payload() -> Result<(), Box<dyn std::error::Error>> {
        let mut package = msi::Package::create(msi::PackageType::Installer, std::io::Cursor::new(Vec::new()))?;
        package.create_table(
            "Property",
            vec![msi::Column::build("Property").primary_key().string(72), msi::Column::build("Value").nullable().string(255)],
        )?;
        let mut properties = msi::Insert::into("Property");
        for (name, value) in [("ProductName", "Test & App"), ("ProductCode", "{12345678-ABCD-1234-1234-123456789012}"), ("ProductVersion", "1.2.3")] {
            properties = properties.row(vec![msi::Value::from(name), msi::Value::from(value)]);
        }
        package.insert_rows(properties)?;
        let msi = package.into_inner()?.into_inner();
        let package = write_msi(&msi, "test.msi", &identity())?;
        let verified = verify(&package)?;
        assert_eq!(verified.setup_file, "test.msi");
        assert_eq!(verified.msi_size, msi.len());
        assert_eq!(verified.msi_sha256.as_slice(), Sha256::digest(&msi).as_slice());
        assert_eq!(verified.display_name, identity().display_name);
        assert_eq!(verified.product_code, identity().product_code);
        assert_eq!(verified.product_version, identity().product_version);
        let mut damaged_package = package.clone();
        let first = damaged_package.first_mut().ok_or("missing ZIP header")?;
        *first ^= 1;
        assert!(verify(&damaged_package).is_err());
        let limits = craft_zip::Limits { max_entries: 4, max_total_bytes: 65536 };
        let mut outer = craft_zip::Archive::open(&package, limits)?;
        let xml_bytes = outer.read("IntuneWinPackage/Metadata/Detection.xml", 2048)?.ok_or("missing metadata")?;
        let encrypted = outer.read("IntuneWinPackage/Contents/IntunePackage.intunewin", 65536)?.ok_or("missing payload")?;
        let mut tampered_content = encrypted.clone();
        *tampered_content.last_mut().ok_or("missing ciphertext")? ^= 1;
        let mut tampered = craft_zip::Writer::new();
        tampered.add("IntuneWinPackage/Contents/IntunePackage.intunewin", &tampered_content, craft_zip::Compression::Stored)?;
        tampered.add("IntuneWinPackage/Metadata/Detection.xml", &xml_bytes, craft_zip::Compression::Stored)?;
        let tampered = tampered.finish()?;
        assert!(verify(&tampered).is_err());
        let expected_hash: [u8; 32] = Sha256::digest(&msi).into();
        assert!(verify_streaming(&mut std::io::Cursor::new(&tampered), &mut tempfile::tempfile()?, &expected_hash, &|| false).is_err());
        let xml_text = std::str::from_utf8(&xml_bytes)?;
        for invalid_xml in [
            xml_text.replace("<Name>", "<Name>duplicate</Name><Name>"),
            xml_text.replace(identity().product_code, "invalid"),
            xml_text.replace("SHA256", "SHA512"),
        ] {
            let mut malformed = craft_zip::Writer::new();
            malformed.add("IntuneWinPackage/Contents/IntunePackage.intunewin", &encrypted, craft_zip::Compression::Stored)?;
            malformed.add("IntuneWinPackage/Metadata/Detection.xml", invalid_xml.as_bytes(), craft_zip::Compression::Stored)?;
            let malformed = malformed.finish()?;
            assert!(verify(&malformed).is_err());
            assert!(verify_streaming(&mut std::io::Cursor::new(&malformed), &mut tempfile::tempfile()?, &expected_hash, &|| false).is_err());
        }
        let root = craft_xml::parse(&xml_bytes)?;
        assert_eq!(root.child_text("Name").as_deref(), Some("Test & App"));
        let info = root.child("EncryptionInfo").ok_or("missing encryption metadata")?;
        let decode =
            |name| -> Result<Vec<u8>, Box<dyn std::error::Error>> { Ok(STANDARD.decode(info.child_text(name).ok_or("missing field")?.as_bytes())?) };
        let key = decode("EncryptionKey")?;
        let mac_key = decode("MacKey")?;
        let iv = decode("InitializationVector")?;
        let expected_mac = decode("Mac")?;
        let digest = decode("FileDigest")?;
        assert_eq!(&encrypted[..32], expected_mac);
        assert_eq!(&encrypted[32..48], iv);

        let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(&mac_key)?;
        mac.update(&encrypted[32..]);
        mac.verify_slice(&expected_mac)?;
        let mut damaged = encrypted[32..].to_vec();
        let first = damaged.first_mut().ok_or("missing IV")?;
        *first ^= 1;
        let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(&mac_key)?;
        mac.update(&damaged);
        assert!(mac.verify_slice(&expected_mac).is_err());

        let mut ciphertext = encrypted[48..].to_vec();
        let plaintext = cbc::Decryptor::<aes::Aes256>::new_from_slices(&key, &iv)?.decrypt_padded::<Pkcs7>(&mut ciphertext)?;
        assert_eq!(Sha256::digest(plaintext).as_slice(), digest);
        let mut inner = craft_zip::Archive::open(plaintext, limits)?;
        assert_eq!(inner.read("test.msi", 65536)?.as_deref(), Some(msi.as_slice()));
        Ok(())
    }

    #[test]
    fn rejects_invalid_input_and_metadata() {
        let msi = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1";
        assert!(matches!(write_msi(b"bad", "test.msi", &identity()), Err(Error::InvalidMetadata)));
        assert!(matches!(write_msi(msi, "../test.msi", &identity()), Err(Error::InvalidMetadata)));
        assert!(matches!(write_msi(msi, "NUL.msi", &identity()), Err(Error::InvalidMetadata)));
        assert!(matches!(write_msi(msi, "☃.msi", &identity()), Err(Error::InvalidMetadata)));
        assert!(matches!(write_msi(msi, "test.exe", &identity()), Err(Error::InvalidMetadata)));
        assert!(matches!(write_msi(&vec![0; MAX_MSI_BYTES + 1], "test.msi", &identity()), Err(Error::TooLarge)));
        let mut bad = identity();
        bad.display_name = "bad\u{0}text";
        assert!(matches!(write_msi(msi, "test.msi", &bad), Err(Error::InvalidMetadata)));
        bad = identity();
        bad.product_code = "{12345678-ABCD-1234-1234-123456789012} & injected";
        assert!(matches!(write_msi(msi, "test.msi", &bad), Err(Error::InvalidMetadata)));
        assert!(verify(b"not an archive").is_err());
        assert!(verify(&[]).is_err());
    }
}
