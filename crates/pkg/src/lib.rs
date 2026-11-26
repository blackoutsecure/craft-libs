#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::unimplemented, clippy::todo, clippy::unreachable)]

//! Bounded, read-only inspection of a narrow macOS component-package subset.

use std::io::{Read, Seek};

const MAX_INFO_BYTES: usize = 1024 * 1024;
const MAX_ATTRIBUTE_BYTES: usize = 4096;
const MAX_COMPONENTS: usize = 128;

/// Why package inspection was refused.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// XAR parsing or bounded member reading failed.
    #[error("package archive: {0}")]
    Archive(#[from] craft_xar::Error),
    /// The metadata XML could not be parsed.
    #[error("PackageInfo XML: {0}")]
    Xml(#[from] craft_xml::Error),
    /// The metadata has an invalid shape or a field exceeds its limit.
    #[error("invalid PackageInfo: {0}")]
    Invalid(&'static str),
}

/// Attributes declared by an untrusted `PackageInfo` document.
#[derive(Debug, PartialEq, Eq)]
pub struct PackageInfo {
    pub identifier: Option<String>,
    pub version: Option<String>,
    pub install_location: Option<String>,
    pub authorization: Option<String>,
    pub postinstall_action: Option<String>,
    /// Whether a direct scripts child occurs under `pkg-info`.
    pub declares_scripts: bool,
}

/// Unauthenticated observations about a flat component package.
#[derive(Debug, PartialEq, Eq)]
pub struct Inspection {
    pub info: PackageInfo,
    /// Presence of the top-level `Payload` member, not proof it is installable.
    pub has_payload_member: bool,
    /// Presence of the top-level `Scripts` member; scripts are never read or executed.
    pub has_scripts_member: bool,
}

/// One component's unauthenticated observations inside a product package.
#[derive(Debug, PartialEq, Eq)]
pub struct ComponentInspection {
    /// Archive directory name, not a local filesystem path.
    pub directory: String,
    pub inspection: Inspection,
}

/// Observed matching components, not a complete installer inventory or selection prediction.
#[derive(Debug, PartialEq, Eq)]
pub struct ProductInspection {
    pub components: Vec<ComponentInspection>,
}

/// Read observed metadata without unpacking payloads or executing installers.
pub fn inspect<R: Read + Seek>(reader: R) -> Result<Inspection, Error> {
    let mut archive = craft_xar::Archive::open(reader)?;
    inspect_component(&mut archive, "")
}

/// Observe immediate `.pkg/PackageInfo` entries without evaluating the Distribution.
pub fn inspect_product<R: Read + Seek>(reader: R) -> Result<ProductInspection, Error> {
    let mut archive = craft_xar::Archive::open(reader)?;
    if !archive.entries().iter().any(|entry| entry.name == "Distribution") {
        return Err(Error::Invalid("missing Distribution"));
    }
    let mut directories = Vec::new();
    for entry in archive.entries() {
        if let Some(directory) = entry.name.strip_suffix("/PackageInfo")
            && directory.ends_with(".pkg")
            && !directory.contains('/')
        {
            if directories.len() == MAX_COMPONENTS {
                return Err(Error::Invalid("component count"));
            }
            directories.push(directory.to_owned());
        }
    }
    if directories.is_empty() {
        return Err(Error::Invalid("missing component PackageInfo"));
    }
    directories.sort_unstable();
    let mut components = Vec::with_capacity(directories.len());
    for directory in directories {
        let inspection = inspect_component(&mut archive, &format!("{directory}/"))?;
        components.push(ComponentInspection { directory, inspection });
    }
    Ok(ProductInspection { components })
}

fn inspect_component<R: Read + Seek>(archive: &mut craft_xar::Archive<R>, prefix: &str) -> Result<Inspection, Error> {
    let payload_name = format!("{prefix}Payload");
    let scripts_name = format!("{prefix}Scripts");
    let has_payload_member = archive.entries().iter().any(|entry| entry.name == payload_name);
    let has_scripts_member = archive.entries().iter().any(|entry| entry.name == scripts_name);
    let info = parse_package_info(&archive.read(&format!("{prefix}PackageInfo"), MAX_INFO_BYTES as u64)?)?;
    Ok(Inspection { info, has_payload_member, has_scripts_member })
}

/// Parse a bounded PackageInfo document; returned values are declarations, not verified facts.
pub fn parse_package_info(bytes: &[u8]) -> Result<PackageInfo, Error> {
    if bytes.len() > MAX_INFO_BYTES {
        return Err(Error::Invalid("document size"));
    }
    let mut options = craft_xml::Options::default().strict();
    options.doctype = craft_xml::Doctype::Reject;
    options.limits.max_input = MAX_INFO_BYTES;
    options.limits.max_depth = 32;
    options.limits.max_nodes = 16_000;
    options.limits.max_elements = 8_000;
    options.limits.max_attrs = 64;
    options.limits.max_attrs_total = 16_000;
    let root = options.parse(bytes)?;
    if root.name != "pkg-info" {
        return Err(Error::Invalid("root element"));
    }
    Ok(PackageInfo {
        identifier: attribute(&root, "identifier")?,
        version: attribute(&root, "version")?,
        install_location: attribute(&root, "install-location")?,
        authorization: attribute(&root, "auth")?,
        postinstall_action: attribute(&root, "postinstall-action")?,
        declares_scripts: root.children("scripts").next().is_some(),
    })
}

fn attribute(root: &craft_xml::El, name: &str) -> Result<Option<String>, Error> {
    match root.attr(name) {
        Some(value) if value.len() > MAX_ATTRIBUTE_BYTES || value.chars().any(char::is_control) => Err(Error::Invalid("attribute")),
        Some(value) => Ok(Some(value.to_owned())),
        None => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{Compression, write::ZlibEncoder};
    use sha1::{Digest, Sha1};
    use std::io::{Cursor, Write};

    fn member(name: &str, data: &[u8], offset: usize) -> String {
        let digest: String = Sha1::digest(data).iter().map(|byte| format!("{byte:02x}")).collect();
        format!(
            "<file><name>{name}</name><type>file</type><data><offset>{offset}</offset><length>{}</length><size>{}</size><encoding style=\"application/octet-stream\"/><archived-checksum style=\"sha1\">{digest}</archived-checksum><extracted-checksum style=\"sha1\">{digest}</extracted-checksum></data></file>",
            data.len(),
            data.len()
        )
    }

    fn wrap(entries: &str, data: &[u8]) -> Result<Vec<u8>, std::io::Error> {
        let toc = format!("<xar><toc><checksum style=\"sha1\"><offset>0</offset><size>20</size></checksum>{entries}</toc></xar>");
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(toc.as_bytes())?;
        let compressed = encoder.finish()?;
        let mut result = Vec::new();
        result.extend_from_slice(b"xar!");
        result.extend_from_slice(&28_u16.to_be_bytes());
        result.extend_from_slice(&1_u16.to_be_bytes());
        result.extend_from_slice(&(compressed.len() as u64).to_be_bytes());
        result.extend_from_slice(&(toc.len() as u64).to_be_bytes());
        result.extend_from_slice(&1_u32.to_be_bytes());
        result.extend_from_slice(&compressed);
        result.extend_from_slice(&Sha1::digest(&compressed));
        result.extend_from_slice(data);
        Ok(result)
    }

    fn archive(payload: bool) -> Result<Vec<u8>, std::io::Error> {
        let info = br#"<pkg-info identifier="org.example.app" version="1.2"/>"#;
        let mut entries = member("PackageInfo", info, 20);
        let mut data = info.to_vec();
        if payload {
            entries.push_str(&member("Payload", b"test", 20 + info.len()));
            data.extend_from_slice(b"test");
        }
        wrap(&entries, &data)
    }

    #[test]
    fn inspects_nested_synthetic_product_without_inferring_selection() -> Result<(), Box<dyn std::error::Error>> {
        let info = br#"<pkg-info identifier="org.example.app" version="1.2"/>"#;
        let distribution = b"<installer-gui-script/>";
        let entries = format!(
            "<file><name>fixture.pkg</name><type>directory</type>{}{}</file>{}",
            member("PackageInfo", info, 20),
            member("Payload", b"payload", 20 + info.len()),
            member("Distribution", distribution, 20 + info.len() + b"payload".len())
        );
        let mut data = info.to_vec();
        data.extend_from_slice(b"payload");
        data.extend_from_slice(distribution);
        let product = inspect_product(Cursor::new(wrap(&entries, &data)?))?;
        assert_eq!(product.components.len(), 1);
        assert_eq!(product.components[0].directory, "fixture.pkg");
        assert_eq!(product.components[0].inspection.info.identifier.as_deref(), Some("org.example.app"));
        assert!(product.components[0].inspection.has_payload_member);
        assert!(!product.components[0].inspection.has_scripts_member);
        Ok(())
    }

    #[test]
    fn inspects_flat_archive_without_inferring_missing_members() -> Result<(), Box<dyn std::error::Error>> {
        let info = inspect(Cursor::new(archive(true)?))?;
        assert_eq!(info.info.identifier.as_deref(), Some("org.example.app"));
        assert_eq!(info.info.version.as_deref(), Some("1.2"));
        assert!(info.has_payload_member);
        assert!(!info.has_scripts_member);
        let info = inspect(Cursor::new(archive(false)?))?;
        assert!(!info.has_payload_member);
        assert_eq!(info.info.install_location, None);
        Ok(())
    }

    #[test]
    fn reports_declared_fields_without_filling_missing_values() -> Result<(), Error> {
        let info = parse_package_info(
            br#"<pkg-info identifier="org.example.app" version="1.2" install-location="/Applications" auth="root"><scripts><postinstall file="./postinstall"/></scripts></pkg-info>"#,
        )?;
        assert_eq!(info.identifier.as_deref(), Some("org.example.app"));
        assert_eq!(info.version.as_deref(), Some("1.2"));
        assert_eq!(info.install_location.as_deref(), Some("/Applications"));
        assert_eq!(info.authorization.as_deref(), Some("root"));
        assert_eq!(info.postinstall_action, None);
        assert!(info.declares_scripts);
        Ok(())
    }

    #[test]
    fn rejects_invalid_and_oversized_metadata() {
        assert!(parse_package_info(b"<other/>").is_err());
        assert!(parse_package_info(b"<pkg-info identifier='a' identifier='b'/>").is_err());
        assert!(parse_package_info(b"<!DOCTYPE pkg-info><pkg-info/>").is_err());
        assert!(parse_package_info(format!("<pkg-info identifier='{}'/>", "a".repeat(MAX_ATTRIBUTE_BYTES + 1)).as_bytes()).is_err());
        assert!(parse_package_info(&vec![0; MAX_INFO_BYTES + 1]).is_err());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn inspects_native_unsigned_component_pkg_without_installation() -> Result<(), Box<dyn std::error::Error>> {
        let temp = tempfile::tempdir()?;
        let payload = temp.path().join("payload");
        let scripts = temp.path().join("scripts");
        std::fs::create_dir(&payload)?;
        std::fs::create_dir(&scripts)?;
        std::fs::write(payload.join("fixture"), b"synthetic test data")?;
        let postinstall = scripts.join("postinstall");
        std::fs::write(&postinstall, b"#!/bin/sh\nexit 37\n")?;
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(postinstall, std::fs::Permissions::from_mode(0o755))?;
        let package = temp.path().join("fixture.pkg");
        let result = std::process::Command::new("/usr/bin/pkgbuild")
            .arg("--root")
            .arg(&payload)
            .arg("--scripts")
            .arg(&scripts)
            .args(["--identifier", "org.example.craft-pkg-test", "--version", "1.2", "--install-location", "/Applications"])
            .arg(&package)
            .output()?;
        assert!(result.status.success());
        let inspected = inspect(std::fs::File::open(package)?)?;
        assert_eq!(inspected.info.identifier.as_deref(), Some("org.example.craft-pkg-test"));
        assert_eq!(inspected.info.version.as_deref(), Some("1.2"));
        assert_eq!(inspected.info.install_location.as_deref(), Some("/Applications"));
        assert!(inspected.has_payload_member);
        assert!(inspected.has_scripts_member);
        assert!(inspected.info.declares_scripts);
        Ok(())
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn inspects_native_product_components_without_installation() -> Result<(), Box<dyn std::error::Error>> {
        let temp = tempfile::tempdir()?;
        let payload = temp.path().join("payload");
        let scripts = temp.path().join("scripts");
        std::fs::create_dir(&payload)?;
        std::fs::create_dir(&scripts)?;
        std::fs::write(payload.join("fixture"), b"synthetic test data")?;
        std::fs::write(scripts.join("postinstall"), b"#!/bin/sh\nexit 37\n")?;
        let first = temp.path().join("first.pkg");
        let second = temp.path().join("second.pkg");
        for (path, identifier) in [(&first, "org.example.first"), (&second, "org.example.second")] {
            let mut command = std::process::Command::new("/usr/bin/pkgbuild");
            command.arg("--root").arg(&payload).args(["--identifier", identifier, "--version", "1.2"]);
            if identifier == "org.example.first" {
                command.arg("--scripts").arg(&scripts);
            }
            let result = command.arg(path).output()?;
            assert!(result.status.success());
        }
        let product = temp.path().join("product.pkg");
        let result =
            std::process::Command::new("/usr/bin/productbuild").arg("--package").arg(&first).arg("--package").arg(&second).arg(&product).output()?;
        assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
        let inspected = inspect_product(std::fs::File::open(&product)?)?;
        assert_eq!(inspected.components.len(), 2);
        assert_eq!(inspected.components[0].directory, "first.pkg");
        assert_eq!(inspected.components[0].inspection.info.identifier.as_deref(), Some("org.example.first"));
        assert_eq!(inspected.components[1].directory, "second.pkg");
        assert_eq!(inspected.components[1].inspection.info.identifier.as_deref(), Some("org.example.second"));
        assert!(inspected.components.iter().all(|component| component.inspection.has_payload_member));
        assert!(inspected.components[0].inspection.has_scripts_member);
        assert!(inspected.components[0].inspection.info.declares_scripts);
        assert!(!inspected.components[1].inspection.has_scripts_member);
        assert!(inspect(std::fs::File::open(product)?).is_err());
        assert!(inspect_product(Cursor::new(archive(true)?)).is_err());
        Ok(())
    }
}
