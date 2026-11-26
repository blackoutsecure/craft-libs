#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::unimplemented, clippy::todo, clippy::unreachable)]

//! Bounded, read-only inspection of a narrow XAR subset; see the crate README.

use std::collections::BTreeSet;
use std::io::{Cursor, Read, Seek, SeekFrom};

use flate2::read::ZlibDecoder;
use sha1::{Digest, Sha1};
use sha2::{Sha256, Sha512};

const MAX_COMPRESSED_TOC: u64 = 4 * 1024 * 1024;
const MAX_TOC: u64 = 8 * 1024 * 1024;
const MAX_READ: u64 = 8 * 1024 * 1024;
const MAX_ENTRIES: usize = 1024;
const MAX_DEPTH: usize = 8;
const MAX_PATH: usize = 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Algorithm {
    Sha1,
    Sha256,
    Sha512,
}

impl Algorithm {
    fn from_header(value: u32) -> Result<Self, Error> {
        match value {
            1 => Ok(Self::Sha1),
            3 => Ok(Self::Sha256),
            4 => Ok(Self::Sha512),
            _ => Err(Error::Invalid("unsupported TOC checksum algorithm")),
        }
    }

    fn from_style(value: &str) -> Result<Self, Error> {
        match value {
            "sha1" => Ok(Self::Sha1),
            "sha256" => Ok(Self::Sha256),
            "sha512" => Ok(Self::Sha512),
            _ => Err(Error::Invalid("unsupported checksum algorithm")),
        }
    }

    fn length(self) -> usize {
        match self {
            Self::Sha1 => 20,
            Self::Sha256 => 32,
            Self::Sha512 => 64,
        }
    }

    fn matches(self, input: &[u8], expected: &[u8]) -> bool {
        match self {
            Self::Sha1 => Sha1::digest(input).as_slice() == expected,
            Self::Sha256 => Sha256::digest(input).as_slice() == expected,
            Self::Sha512 => Sha512::digest(input).as_slice() == expected,
        }
    }
}

#[derive(Clone, Debug)]
struct Checksum {
    algorithm: Algorithm,
    value: Vec<u8>,
}

/// Why an archive or member was refused.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The archive is malformed or lies outside the supported subset.
    #[error("invalid or unsupported XAR: {0}")]
    Invalid(&'static str),
    /// A size or count exceeds a safety limit.
    #[error("XAR limit exceeded: {0}")]
    Limit(&'static str),
    /// The input could not be read or sought.
    #[error("XAR I/O: {0}")]
    Io(#[from] std::io::Error),
    /// The bounded XML parser refused the TOC.
    #[error("XAR TOC XML: {0}")]
    Xml(#[from] craft_xml::Error),
}

/// A regular file described by the untrusted archive.
#[derive(Clone, Debug)]
pub struct Entry {
    /// A bounded relative path; no filesystem extraction is performed.
    pub name: String,
    /// Declared uncompressed size.
    pub size: u64,
    offset: u64,
    length: u64,
    compressed: bool,
    archived_hash: Checksum,
    extracted_hash: Checksum,
}

/// An indexed archive. Keep the underlying reader unchanged until finished.
pub struct Archive<R> {
    reader: R,
    heap_start: u64,
    entries: Vec<Entry>,
}

struct Index {
    entries: Vec<Entry>,
    names: BTreeSet<String>,
    count: usize,
    heap_size: u64,
    checksum_size: u64,
}

impl Index {
    fn add(&mut self, file: &craft_xml::El, parent: &str, depth: usize) -> Result<(), Error> {
        if depth > MAX_DEPTH {
            return Err(Error::Limit("entry depth"));
        }
        self.count += 1;
        if self.count > MAX_ENTRIES {
            return Err(Error::Limit("entry count"));
        }
        let name = component_name(file)?;
        if name.is_empty()
            || name.len() > 255
            || name == "."
            || name == ".."
            || name.chars().any(|character| character.is_control() || matches!(character, '/' | '\\'))
        {
            return Err(Error::Invalid("unsafe entry name"));
        }
        let path = if parent.is_empty() { name } else { format!("{parent}/{name}") };
        if path.len() > MAX_PATH || !self.names.insert(path.clone()) {
            return Err(Error::Invalid("unsafe or duplicate entry path"));
        }
        match value(file, "type")?.as_str() {
            "directory" => {
                if file.children("data").next().is_some() {
                    return Err(Error::Invalid("directory data"));
                }
                for child in file.children("file") {
                    self.add(child, &path, depth + 1)?;
                }
            }
            "file" => {
                if file.children("file").next().is_some() {
                    return Err(Error::Invalid("nested regular file"));
                }
                let data = child(file, "data")?;
                let offset = number(data, "offset")?;
                let stored_size = number(data, "length")?;
                let size = number(data, "size")?;
                if offset < self.checksum_size || offset.checked_add(stored_size).is_none_or(|end| end > self.heap_size) {
                    return Err(Error::Invalid("member outside heap"));
                }
                let encoding = child(data, "encoding")?.attr("style").ok_or(Error::Invalid("missing encoding"))?;
                let compressed = match encoding {
                    "application/x-gzip" => true,
                    "application/octet-stream" => false,
                    _ => return Err(Error::Invalid("unsupported encoding")),
                };
                if !compressed && stored_size != size {
                    return Err(Error::Invalid("stored member size mismatch"));
                }
                self.entries.push(Entry {
                    name: path,
                    size,
                    offset,
                    length: stored_size,
                    compressed,
                    archived_hash: hash(data, "archived-checksum")?,
                    extracted_hash: hash(data, "extracted-checksum")?,
                });
            }
            _ => return Err(Error::Invalid("non-regular entry")),
        }
        Ok(())
    }
}

impl<R: Read + Seek> Archive<R> {
    /// Index a version-1 XAR with supported TOC and member checksums.
    pub fn open(mut reader: R) -> Result<Self, Error> {
        let length = reader.seek(SeekFrom::End(0))?;
        reader.seek(SeekFrom::Start(0))?;
        let mut header = [0_u8; 28];
        reader.read_exact(&mut header)?;
        if &header[..4] != b"xar!" || be16(&header[6..8]) != 1 {
            return Err(Error::Invalid("header or version"));
        }
        let algorithm = Algorithm::from_header(be32(&header[24..28]))?;
        let checksum_size = algorithm.length() as u64;
        let header_size = u64::from(be16(&header[4..6]));
        let compressed_size = be64(&header[8..16]);
        let toc_size = be64(&header[16..24]);
        if !(28..=4096).contains(&header_size) || compressed_size > MAX_COMPRESSED_TOC || toc_size > MAX_TOC {
            return Err(Error::Limit("header or TOC"));
        }
        let heap_start = header_size.checked_add(compressed_size).ok_or(Error::Invalid("TOC offset overflow"))?;
        if heap_start.checked_add(checksum_size).is_none_or(|end| end > length) {
            return Err(Error::Invalid("TOC or checksum outside archive"));
        }
        reader.seek(SeekFrom::Start(header_size))?;
        let compressed = read_exact_bounded(&mut reader, compressed_size, MAX_COMPRESSED_TOC)?;
        let mut expected = vec![0_u8; algorithm.length()];
        reader.read_exact(&mut expected)?;
        if !algorithm.matches(&compressed, &expected) {
            return Err(Error::Invalid("TOC checksum mismatch"));
        }
        let toc = inflate(&compressed, toc_size, MAX_TOC)?;
        let mut options = craft_xml::Options::default().strict();
        options.doctype = craft_xml::Doctype::Reject;
        options.limits.max_input = MAX_TOC as usize;
        options.limits.max_depth = 32;
        options.limits.max_nodes = 32_000;
        options.limits.max_elements = 16_000;
        options.limits.max_attrs = 32;
        options.limits.max_attrs_total = 16_000;
        let root = options.parse(&toc)?;
        if root.name != "xar" {
            return Err(Error::Invalid("TOC root"));
        }
        let table = child(&root, "toc")?;
        let checksum = child(table, "checksum")?;
        let checksum_style = checksum.attr("style").ok_or(Error::Invalid("missing TOC checksum style"))?;
        if Algorithm::from_style(checksum_style)? != algorithm || number(checksum, "offset")? != 0 || number(checksum, "size")? != checksum_size {
            return Err(Error::Invalid("TOC checksum location"));
        }
        let mut index = Index { entries: Vec::new(), names: BTreeSet::new(), count: 0, heap_size: length - heap_start, checksum_size };
        for file in table.children("file") {
            index.add(file, "", 1)?;
        }
        let mut ranges: Vec<_> =
            index.entries.iter().filter(|entry| entry.length > 0).map(|entry| (entry.offset, entry.offset + entry.length)).collect();
        ranges.sort_unstable();
        if ranges.windows(2).any(|pair| pair[0].1 > pair[1].0) {
            return Err(Error::Invalid("overlapping members"));
        }
        Ok(Self { reader, heap_start, entries: index.entries })
    }

    /// List indexed members; names, sizes and checksums are not authenticated.
    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    /// Read one member into memory, checking both checksums and the caller's limit.
    pub fn read(&mut self, name: &str, max_bytes: u64) -> Result<Vec<u8>, Error> {
        let entry = self.entries.iter().find(|entry| entry.name == name).ok_or(Error::Invalid("missing member"))?;
        if entry.size > max_bytes || entry.size > MAX_READ || entry.length > MAX_READ {
            return Err(Error::Limit("member size"));
        }
        self.reader.seek(SeekFrom::Start(self.heap_start + entry.offset))?;
        let stored = read_exact_bounded(&mut self.reader, entry.length, MAX_READ)?;
        if !entry.archived_hash.algorithm.matches(&stored, &entry.archived_hash.value) {
            return Err(Error::Invalid("archived member checksum mismatch"));
        }
        let bytes = if entry.compressed { inflate(&stored, entry.size, MAX_READ)? } else { stored };
        if !entry.extracted_hash.algorithm.matches(&bytes, &entry.extracted_hash.value) {
            return Err(Error::Invalid("extracted member checksum mismatch"));
        }
        Ok(bytes)
    }
}

fn read_exact_bounded(reader: &mut impl Read, size: u64, max: u64) -> Result<Vec<u8>, Error> {
    if size > max {
        return Err(Error::Limit("read size"));
    }
    let size = usize::try_from(size).map_err(|_| Error::Limit("read size"))?;
    let mut bytes = vec![0_u8; size];
    reader.read_exact(&mut bytes)?;
    Ok(bytes)
}

fn inflate(input: &[u8], expected: u64, max: u64) -> Result<Vec<u8>, Error> {
    if expected > max {
        return Err(Error::Limit("inflated size"));
    }
    let mut decoder = ZlibDecoder::new(Cursor::new(input));
    let mut result = Vec::new();
    (&mut decoder).take(expected + 1).read_to_end(&mut result)?;
    if result.len() as u64 != expected || decoder.total_in() != input.len() as u64 {
        return Err(Error::Invalid("compressed size mismatch"));
    }
    Ok(result)
}

fn child<'a>(parent: &'a craft_xml::El, name: &'a str) -> Result<&'a craft_xml::El, Error> {
    let mut children = parent.children(name);
    let first = children.next().ok_or(Error::Invalid("missing TOC field"))?;
    if children.next().is_some() {
        return Err(Error::Invalid("duplicate TOC field"));
    }
    Ok(first)
}

fn component_name(file: &craft_xml::El) -> Result<String, Error> {
    let mut names = file.children("name");
    let first = names.next().ok_or(Error::Invalid("missing entry name"))?;
    if first.elements().next().is_some() {
        return Err(Error::Invalid("nested entry name"));
    }
    let name = first.text();
    if let Some(second) = names.next() {
        // Apple's productbuild may emit two identical names for a component member.
        if second.elements().next().is_some() || second.text() != name || names.next().is_some() {
            return Err(Error::Invalid("ambiguous entry name"));
        }
    }
    Ok(name.into_owned())
}

fn value(parent: &craft_xml::El, name: &str) -> Result<String, Error> {
    let item = child(parent, name)?;
    if item.elements().next().is_some() {
        return Err(Error::Invalid("nested scalar"));
    }
    Ok(item.text().into_owned())
}

fn number(parent: &craft_xml::El, name: &str) -> Result<u64, Error> {
    let text = value(parent, name)?;
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(Error::Invalid("nondecimal TOC number"));
    }
    text.parse().map_err(|_| Error::Invalid("TOC number overflow"))
}

fn hash(parent: &craft_xml::El, name: &str) -> Result<Checksum, Error> {
    let item = child(parent, name)?;
    if item.elements().next().is_some() {
        return Err(Error::Invalid("unsupported member checksum"));
    }
    let style = item.attr("style").ok_or(Error::Invalid("missing member checksum style"))?;
    let algorithm = Algorithm::from_style(style)?;
    let text = item.text();
    if text.len() != algorithm.length() * 2 || !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(Error::Invalid("member checksum encoding"));
    }
    let mut result = vec![0_u8; algorithm.length()];
    for (index, pair) in text.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let digit = |byte: u8| -> u8 { if byte.is_ascii_digit() { byte - b'0' } else { byte.to_ascii_lowercase() - b'a' + 10 } };
        result[index] = digit(pair[0]) * 16 + digit(pair[1]);
    }
    Ok(Checksum { algorithm, value: result })
}

fn be16(bytes: &[u8]) -> u16 {
    u16::from_be_bytes([bytes[0], bytes[1]])
}
fn be32(bytes: &[u8]) -> u32 {
    u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}
fn be64(bytes: &[u8]) -> u64 {
    u64::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7]])
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{Compression, write::ZlibEncoder};
    use std::io::Write;

    fn zlib(bytes: &[u8]) -> Result<Vec<u8>, std::io::Error> {
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(bytes)?;
        encoder.finish()
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    fn fixture(name: &str, extra_file: &str) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        fixture_with_algorithm(name, extra_file, Algorithm::Sha1)
    }

    fn fixture_with_algorithm(name: &str, extra_file: &str, algorithm: Algorithm) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        let plain = b"safe metadata";
        let stored = zlib(plain)?;
        let (style, code) = match algorithm {
            Algorithm::Sha1 => ("sha1", 1_u32),
            Algorithm::Sha256 => ("sha256", 3_u32),
            Algorithm::Sha512 => ("sha512", 4_u32),
        };
        let digest = |bytes: &[u8]| match algorithm {
            Algorithm::Sha1 => Sha1::digest(bytes).to_vec(),
            Algorithm::Sha256 => Sha256::digest(bytes).to_vec(),
            Algorithm::Sha512 => Sha512::digest(bytes).to_vec(),
        };
        let checksum_size = algorithm.length();
        let entry = format!(
            "<file><name>{name}</name><type>file</type><data><offset>{checksum_size}</offset><length>{}</length><size>{}</size><encoding style=\"application/x-gzip\"/><archived-checksum style=\"{style}\">{}</archived-checksum><extracted-checksum style=\"{style}\">{}</extracted-checksum></data></file>",
            stored.len(),
            plain.len(),
            hex(&digest(&stored)),
            hex(&digest(plain)),
        );
        let toc =
            format!("<xar><toc><checksum style=\"{style}\"><offset>0</offset><size>{checksum_size}</size></checksum>{entry}{extra_file}</toc></xar>");
        let compressed = zlib(toc.as_bytes())?;
        let mut result = Vec::new();
        result.extend_from_slice(b"xar!");
        result.extend_from_slice(&28_u16.to_be_bytes());
        result.extend_from_slice(&1_u16.to_be_bytes());
        result.extend_from_slice(&(compressed.len() as u64).to_be_bytes());
        result.extend_from_slice(&(toc.len() as u64).to_be_bytes());
        result.extend_from_slice(&code.to_be_bytes());
        result.extend_from_slice(&compressed);
        result.extend_from_slice(&digest(&compressed));
        result.extend_from_slice(&stored);
        Ok(result)
    }

    #[test]
    fn reads_sha2_and_rejects_bad_toc_digest() -> Result<(), Box<dyn std::error::Error>> {
        for algorithm in [Algorithm::Sha256, Algorithm::Sha512] {
            let bytes = fixture_with_algorithm("PackageInfo", "", algorithm)?;
            assert_eq!(Archive::open(Cursor::new(&bytes))?.read("PackageInfo", 13)?, b"safe metadata");
            let mut corrupted = bytes;
            corrupted[28] ^= 1;
            assert!(Archive::open(Cursor::new(corrupted)).is_err());
        }
        Ok(())
    }

    #[test]
    fn reads_metadata_and_rejects_tampering_and_bad_names() -> Result<(), Box<dyn std::error::Error>> {
        let bytes = fixture("PackageInfo", "")?;
        let mut archive = Archive::open(Cursor::new(&bytes))?;
        assert_eq!(archive.entries().len(), 1);
        assert_eq!(archive.read("PackageInfo", 13)?, b"safe metadata");
        assert!(archive.read("PackageInfo", 12).is_err());
        assert!(archive.read("missing", 100).is_err());
        let mut tampered = bytes.clone();
        let last = tampered.last_mut().ok_or("missing data")?;
        *last ^= 1;
        assert!(Archive::open(Cursor::new(tampered))?.read("PackageInfo", 100).is_err());
        let mut bad_toc = bytes.clone();
        bad_toc[28] ^= 1;
        assert!(Archive::open(Cursor::new(bad_toc)).is_err());
        for name in ["..", "../PackageInfo", "x\\y"] {
            assert!(Archive::open(Cursor::new(fixture(name, "")?)).is_err());
        }
        assert!(Archive::open(Cursor::new(fixture("PackageInfo", "<file><name>PackageInfo</name><type>file</type></file>")?)).is_err());
        let overlap = "<file><name>Other</name><type>file</type><data><offset>20</offset><length>1</length><size>1</size><encoding style=\"application/octet-stream\"/><archived-checksum style=\"sha1\">0000000000000000000000000000000000000000</archived-checksum><extracted-checksum style=\"sha1\">0000000000000000000000000000000000000000</extracted-checksum></data></file>";
        assert!(Archive::open(Cursor::new(fixture("PackageInfo", overlap)?)).is_err());
        let nested = "<file><name>nested</name><type>directory</type><file><name>child</name></file></file>";
        assert!(Archive::open(Cursor::new(fixture("PackageInfo", nested)?)).is_err());
        let mut wrong_size = bytes;
        wrong_size[16..24].copy_from_slice(&1_u64.to_be_bytes());
        assert!(Archive::open(Cursor::new(wrong_size)).is_err());
        Ok(())
    }

    #[test]
    fn nested_paths_enforce_bounds_and_reject_ambiguous_names() -> Result<(), Box<dyn std::error::Error>> {
        let duplicate_name = "PackageInfo</name><name>PackageInfo";
        assert_eq!(Archive::open(Cursor::new(fixture(duplicate_name, "")?))?.read("PackageInfo", 13)?, b"safe metadata");
        assert!(Archive::open(Cursor::new(fixture("PackageInfo</name><name>Other", "")?)).is_err());
        assert!(Archive::open(Cursor::new(fixture("PackageInfo</name><name>PackageInfo</name><name>PackageInfo", "")?)).is_err());
        let traversal = "<file><name>dir</name><type>directory</type><file><name>..</name><type>directory</type></file></file>";
        assert!(Archive::open(Cursor::new(fixture("PackageInfo", traversal)?)).is_err());
        let duplicate = "<file><name>dir</name><type>directory</type></file><file><name>dir</name><type>directory</type></file>";
        assert!(Archive::open(Cursor::new(fixture("PackageInfo", duplicate)?)).is_err());
        let directory_data = "<file><name>dir</name><type>directory</type><data/></file>";
        assert!(Archive::open(Cursor::new(fixture("PackageInfo", directory_data)?)).is_err());
        let mut too_deep = String::new();
        for index in 0..=MAX_DEPTH {
            too_deep.push_str(&format!("<file><name>d{index}</name><type>directory</type>"));
        }
        too_deep.push_str(&"</file>".repeat(MAX_DEPTH + 1));
        assert!(matches!(Archive::open(Cursor::new(fixture("PackageInfo", &too_deep)?)), Err(Error::Limit("entry depth"))));
        let mut too_many = String::new();
        for index in 0..MAX_ENTRIES {
            too_many.push_str(&format!("<file><name>d{index}</name><type>directory</type></file>"));
        }
        assert!(matches!(Archive::open(Cursor::new(fixture("PackageInfo", &too_many)?)), Err(Error::Limit("entry count"))));
        Ok(())
    }

    #[test]
    fn refuses_truncated_and_oversized_headers() {
        assert!(Archive::open(Cursor::new(b"xar!")).is_err());
        let mut header = vec![0_u8; 28];
        header[..4].copy_from_slice(b"xar!");
        header[4..6].copy_from_slice(&28_u16.to_be_bytes());
        header[6..8].copy_from_slice(&1_u16.to_be_bytes());
        header[8..16].copy_from_slice(&(MAX_COMPRESSED_TOC + 1).to_be_bytes());
        header[24..28].copy_from_slice(&1_u32.to_be_bytes());
        assert!(matches!(Archive::open(Cursor::new(header)), Err(Error::Limit(_))));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn native_sha2_archives_validate_and_reject_tampering() -> Result<(), Box<dyn std::error::Error>> {
        let temp = tempfile::tempdir()?;
        let input = temp.path().join("input");
        std::fs::create_dir(&input)?;
        std::fs::write(input.join("PackageInfo"), b"synthetic metadata")?;
        for algorithm in ["sha256", "sha512"] {
            let package = temp.path().join(format!("{algorithm}.xar"));
            let output = std::process::Command::new("/usr/bin/xar")
                .current_dir(&input)
                .arg("-cf")
                .arg(&package)
                .args(["--toc-cksum", algorithm, "--file-cksum", algorithm, "PackageInfo"])
                .output()?;
            assert!(output.status.success());
            let bytes = std::fs::read(package)?;
            let mut reader = Archive::open(Cursor::new(&bytes))?;
            assert_eq!(reader.read("PackageInfo", 128)?, b"synthetic metadata");
            let entry = reader.entries().first().ok_or("missing entry")?;
            let at = usize::try_from(reader.heap_start + entry.offset)?;
            let mut tampered = bytes;
            tampered[at] ^= 1;
            assert!(Archive::open(Cursor::new(tampered))?.read("PackageInfo", 128).is_err());
        }
        Ok(())
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn native_unsigned_pkg_matches_xar_extraction() -> Result<(), Box<dyn std::error::Error>> {
        let temp = tempfile::tempdir()?;
        let payload = temp.path().join("payload");
        let extracted = temp.path().join("extracted");
        std::fs::create_dir(&payload)?;
        std::fs::create_dir(&extracted)?;
        std::fs::write(payload.join("fixture"), b"synthetic test data")?;
        let package = temp.path().join("fixture.pkg");
        let status = std::process::Command::new("/usr/bin/pkgbuild")
            .args(["--root"])
            .arg(&payload)
            .args(["--identifier", "org.example.craft-xar-test", "--version", "1.0", "--install-location", "/Applications"])
            .arg(&package)
            .output()?;
        assert!(status.status.success());
        let status = std::process::Command::new("/usr/bin/xar").args(["-xf"]).arg(&package).arg("-C").arg(&extracted).arg("PackageInfo").output()?;
        assert!(status.status.success());
        let mut archive = Archive::open(std::fs::File::open(package)?)?;
        assert_eq!(archive.read("PackageInfo", 1024 * 1024)?, std::fs::read(extracted.join("PackageInfo"))?);
        Ok(())
    }
}
