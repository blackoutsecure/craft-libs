#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::unimplemented, clippy::todo, clippy::unreachable)]

//! Bounded, unauthenticated observations of a narrow UDIF metadata layout.

use std::collections::BTreeMap;
use std::io::{self, Cursor, Read, Seek, SeekFrom};
use std::time::Instant;

use craft_plist::{Limits, Value, parse_xml_with_limits};
use flate2::read::ZlibDecoder;

const TRAILER_SIZE: u64 = 512;
const MAX_PLIST: u64 = 8 * 1024 * 1024;
const MAX_MAPS: usize = 1024;
const MAX_RUNS: usize = 32_768;
const MAP_HEADER: usize = 204;
const RUN_SIZE: usize = 40;
const COMMENT: u32 = 0x7fff_fffe;
const TERMINATOR: u32 = 0xffff_ffff;
const RAW: u32 = 1;
const ZERO: u32 = 0;
const ZLIB: u32 = 0x8000_0005;
const MAX_READ: u64 = 8 * 1024 * 1024;
const MAX_RUN_BYTES: u64 = 16 * 1024 * 1024;
const MAX_VERIFY_BYTES: u64 = 8 * 1024 * 1024 * 1024;
const IGNORED: u32 = 2;
const CRC32: u32 = 2;

/// Why the image metadata could not be observed.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// An offset, length, or required metadata field is malformed or unsupported.
    #[error("invalid or unsupported UDIF: {0}")]
    Invalid(&'static str),
    /// A configured metadata limit was exceeded.
    #[error("UDIF limit exceeded: {0}")]
    Limit(&'static str),
    /// Reading or seeking the image failed.
    #[error("UDIF I/O: {0}")]
    Io(#[from] std::io::Error),
    /// The bounded property-list reader rejected the metadata.
    #[error("UDIF property list: {0}")]
    Plist(#[from] craft_plist::FormatError),
    /// The caller stopped the read.
    #[error("UDIF read cancelled")]
    Cancelled,
}

/// Unauthenticated values declared by the image. No image content has been validated.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Metadata {
    pub data_fork_bytes: u64,
    pub declared_sectors: u64,
    pub declared_uncompressed_bytes: u64,
    pub block_map_count: usize,
    /// Declared run types and counts, excluding comments and terminators.
    pub run_types: BTreeMap<u32, usize>,
}

#[derive(Clone, Copy, Debug)]
struct Run {
    kind: u32,
    start: u64,
    sectors: u64,
    stored_offset: u64,
    stored_len: u64,
    map: usize,
    order: usize,
}

#[derive(Clone, Copy)]
struct Checksum {
    kind: u32,
    bits: u32,
    value: u32,
}

struct Index {
    metadata: Metadata,
    data_offset: u64,
    data_len: u64,
    single_segment: bool,
    runs: Vec<Run>,
    map_checksums: Vec<Checksum>,
    master_checksum: Checksum,
}

/// Observe trailer fields and block-map structure without reading or executing image content.
pub fn inspect<R: Read + Seek>(mut reader: R) -> Result<Metadata, Error> {
    Ok(index(&mut reader)?.metadata)
}

fn index<R: Read + Seek>(reader: &mut R) -> Result<Index, Error> {
    let length = reader.seek(SeekFrom::End(0))?;
    let trailer_offset = length.checked_sub(TRAILER_SIZE).ok_or(Error::Invalid("truncated trailer"))?;
    reader.seek(SeekFrom::Start(trailer_offset))?;
    let mut trailer = [0_u8; TRAILER_SIZE as usize];
    reader.read_exact(&mut trailer)?;
    if &trailer[..4] != b"koly" || be32(&trailer[4..8]) != 4 || be32(&trailer[8..12]) != TRAILER_SIZE as u32 {
        return Err(Error::Invalid("trailer signature, version, or size"));
    }

    let data_offset = be64(&trailer[24..32]);
    let data_size = be64(&trailer[32..40]);
    let xml_offset = be64(&trailer[216..224]);
    let xml_size = be64(&trailer[224..232]);
    let sectors = be64(&trailer[492..500]);
    let segment_number = be32(&trailer[56..60]);
    let segment_count = be32(&trailer[60..64]);
    let single_segment = be64(&trailer[16..24]) == 0 && segment_number <= 1 && segment_count <= 1;
    let master_checksum = checksum(&trailer[352..488]);
    let data_end = data_offset.checked_add(data_size).ok_or(Error::Invalid("data range overflow"))?;
    let xml_end = xml_offset.checked_add(xml_size).ok_or(Error::Invalid("property-list range overflow"))?;
    if data_end > trailer_offset || xml_end > trailer_offset || xml_size == 0 {
        return Err(Error::Invalid("metadata or data outside image"));
    }
    if data_size != 0 && data_offset < xml_end && xml_offset < data_end {
        return Err(Error::Invalid("overlapping data and property list"));
    }
    if xml_size > MAX_PLIST {
        return Err(Error::Limit("property-list bytes"));
    }
    let declared_uncompressed_bytes = sectors.checked_mul(512).ok_or(Error::Invalid("sector count overflow"))?;
    let xml_len = usize::try_from(xml_size).map_err(|_| Error::Limit("property-list bytes"))?;
    let mut xml = vec![0_u8; xml_len];
    reader.seek(SeekFrom::Start(xml_offset))?;
    reader.read_exact(&mut xml)?;
    let limits =
        Limits { max_input_bytes: MAX_PLIST as usize, max_objects: 16_000, max_nodes: 16_000, max_depth: 32, max_expanded_bytes: MAX_PLIST as usize };
    let plist = parse_xml_with_limits(&xml, limits)?;
    let resources = unique(&plist, "resource-fork")?;
    let maps = unique(resources, "blkx")?.as_array().ok_or(Error::Invalid("block maps are not an array"))?;
    if maps.is_empty() {
        return Err(Error::Invalid("empty block-map array"));
    }
    if maps.len() > MAX_MAPS {
        return Err(Error::Limit("block-map count"));
    }
    let mut total_runs = 0_usize;
    let mut run_types = BTreeMap::new();
    let mut runs = Vec::new();
    let mut map_checksums = Vec::with_capacity(maps.len());
    for (map_index, map) in maps.iter().enumerate() {
        let Value::Data(bytes) = unique(map, "Data")? else {
            return Err(Error::Invalid("block-map data"));
        };
        observe_map(bytes, sectors, map_index, &mut total_runs, &mut run_types, &mut runs)?;
        map_checksums.push(checksum(&bytes[64..200]));
    }
    Ok(Index {
        metadata: Metadata {
            data_fork_bytes: data_size,
            declared_sectors: sectors,
            declared_uncompressed_bytes,
            block_map_count: maps.len(),
            run_types,
        },
        data_offset,
        data_len: data_size,
        single_segment,
        runs,
        map_checksums,
        master_checksum,
    })
}

fn observe_map(
    bytes: &[u8],
    image_sectors: u64,
    map_index: usize,
    total_runs: &mut usize,
    run_types: &mut BTreeMap<u32, usize>,
    runs: &mut Vec<Run>,
) -> Result<(), Error> {
    if bytes.len() < MAP_HEADER || !bytes.starts_with(b"mish") || be32(&bytes[4..8]) != 1 {
        return Err(Error::Invalid("block-map header"));
    }
    let map_start = be64(&bytes[8..16]);
    let map_sectors = be64(&bytes[16..24]);
    let map_offset = be64(&bytes[24..32]);
    if map_start.checked_add(map_sectors).is_none_or(|end| end > image_sectors) {
        return Err(Error::Invalid("block-map sector range"));
    }
    let count = usize::try_from(be32(&bytes[200..204])).map_err(|_| Error::Limit("run count"))?;
    *total_runs = total_runs.checked_add(count).ok_or(Error::Limit("run count"))?;
    if *total_runs > MAX_RUNS {
        return Err(Error::Limit("run count"));
    }
    let expected = count.checked_mul(RUN_SIZE).and_then(|size| size.checked_add(MAP_HEADER)).ok_or(Error::Limit("run count"))?;
    if count == 0 || bytes.len() != expected {
        return Err(Error::Invalid("block-map length"));
    }
    for (index, run) in bytes[MAP_HEADER..].as_chunks::<RUN_SIZE>().0.iter().enumerate() {
        let kind = be32(&run[..4]);
        let start = be64(&run[8..16]);
        let count = be64(&run[16..24]);
        if kind == TERMINATOR {
            if index + 1 != (expected - MAP_HEADER) / RUN_SIZE || count != 0 {
                return Err(Error::Invalid("block-map terminator"));
            }
        } else if kind != COMMENT {
            if start.checked_add(count).is_none_or(|end| end > map_sectors) {
                return Err(Error::Invalid("run sector range"));
            }
            *run_types.entry(kind).or_insert(0) += 1;
            runs.push(Run {
                kind,
                start: map_start + start,
                sectors: count,
                stored_offset: map_offset.checked_add(be64(&run[24..32])).ok_or(Error::Invalid("stored run offset overflow"))?,
                stored_len: be64(&run[32..40]),
                map: map_index,
                order: index,
            });
        }
    }
    if be32(&bytes[expected - RUN_SIZE..expected - RUN_SIZE + 4]) != TERMINATOR {
        return Err(Error::Invalid("missing block-map terminator"));
    }
    Ok(())
}

fn checksum(bytes: &[u8]) -> Checksum {
    Checksum { kind: be32(&bytes[..4]), bits: be32(&bytes[4..8]), value: be32(&bytes[8..12]) }
}

/// Experimental sector reader. The source must remain unchanged.
pub struct Image<R> {
    reader: R,
    index: Index,
}

impl<R: Read + Seek> Image<R> {
    /// Index a narrow, single-segment image. Unknown run types remain unsupported for reads.
    pub fn open(mut reader: R) -> Result<Self, Error> {
        let mut index = index(&mut reader)?;
        if !index.single_segment {
            return Err(Error::Invalid("segmented image"));
        }
        for run in &index.runs {
            if run.sectors == 0 && (run.stored_len != 0 || !matches!(run.kind, ZERO | RAW | ZLIB | IGNORED)) {
                return Err(Error::Invalid("unsupported empty run"));
            }
        }
        index.runs.retain(|run| run.sectors != 0);
        index.runs.sort_unstable_by_key(|run| run.start);
        if index.runs.windows(2).any(|pair| pair[0].start + pair[0].sectors > pair[1].start) {
            return Err(Error::Invalid("overlapping logical runs"));
        }
        let mut stored_ranges = Vec::new();
        for run in &index.runs {
            if matches!(run.kind, RAW | ZLIB) {
                let end = run.stored_offset.checked_add(run.stored_len).ok_or(Error::Invalid("stored run overflow"))?;
                if end > index.data_len {
                    return Err(Error::Invalid("stored run outside data fork"));
                }
                if run.stored_len > 0 {
                    stored_ranges.push((run.stored_offset, end));
                }
            } else if run.kind == ZERO && run.stored_len != 0 {
                return Err(Error::Invalid("zero run has stored data"));
            }
        }
        stored_ranges.sort_unstable();
        if stored_ranges.windows(2).any(|pair| pair[0].1 > pair[1].0) {
            return Err(Error::Invalid("overlapping stored runs"));
        }
        Ok(Self { reader, index })
    }

    /// Metadata is untrusted and is not an integrity or trust verdict.
    pub fn metadata(&self) -> &Metadata {
        &self.index.metadata
    }

    /// Check CRC-32 metadata and supported non-ignored runs, subject to a caller-selected byte budget.
    ///
    /// CRCs are not authentication. Ignored runs, the data-fork checksum and signatures are not verified.
    pub fn verify_crc32(&mut self, max_bytes: u64, mut cancelled: impl FnMut() -> bool) -> Result<(), Error> {
        if cancelled() {
            return Err(Error::Cancelled);
        }
        if max_bytes > MAX_VERIFY_BYTES {
            return Err(Error::Limit("verification budget"));
        }
        let master = self.index.master_checksum;
        if master.kind != CRC32 || master.bits != 32 {
            return Err(Error::Invalid("unsupported master checksum"));
        }
        let checksums = self.index.map_checksums.clone();
        let mut master_hasher = crc32fast::Hasher::new();
        for declared in &checksums {
            if cancelled() {
                return Err(Error::Cancelled);
            }
            if declared.kind != CRC32 || declared.bits != 32 {
                return Err(Error::Invalid("unsupported block-map checksum"));
            }
            master_hasher.update(&declared.value.to_be_bytes());
        }
        if master_hasher.finalize() != master.value {
            return Err(Error::Invalid("master checksum mismatch"));
        }
        let mut runs = self.index.runs.clone();
        runs.sort_unstable_by_key(|run| (run.map, run.order));
        let mut total = 0_u64;
        for run in &runs {
            if cancelled() {
                return Err(Error::Cancelled);
            }
            if run.kind == IGNORED {
                continue;
            }
            if !matches!(run.kind, ZERO | RAW | ZLIB) {
                return Err(Error::Invalid("unsupported checksum run type"));
            }
            let bytes = run.sectors.checked_mul(512).ok_or(Error::Limit("verification budget"))?;
            total = total.checked_add(bytes).ok_or(Error::Limit("verification budget"))?;
            if total > max_bytes {
                return Err(Error::Limit("verification budget"));
            }
        }
        let mut cursor = 0;
        for (map_index, expected) in checksums.iter().enumerate() {
            if cancelled() {
                return Err(Error::Cancelled);
            }
            let mut hasher = crc32fast::Hasher::new();
            while cursor < runs.len() && runs[cursor].map == map_index {
                let run = runs[cursor];
                cursor += 1;
                if run.kind == IGNORED {
                    continue;
                }
                let mut start = run.start;
                let mut remaining = run.sectors;
                while remaining > 0 {
                    if cancelled() {
                        return Err(Error::Cancelled);
                    }
                    let count = remaining.min(MAX_READ / 512);
                    let bytes = self.read_sectors(start, count, &mut cancelled)?;
                    hasher.update(&bytes);
                    start += count;
                    remaining -= count;
                }
            }
            if hasher.finalize() != expected.value {
                return Err(Error::Invalid("block-map checksum mismatch"));
            }
        }
        Ok(())
    }

    /// Restrict byte-oriented access to a sector range, output budget, deadline and cancellation.
    pub fn bounded_reader<F: FnMut() -> bool>(
        self,
        start: u64,
        count: u64,
        byte_budget: u64,
        deadline: Instant,
        cancelled: F,
    ) -> Result<BoundedReader<R, F>, Error> {
        let end = start.checked_add(count).ok_or(Error::Invalid("requested sector range"))?;
        if end > self.index.metadata.declared_sectors {
            return Err(Error::Invalid("requested sector range"));
        }
        let length = count.checked_mul(512).ok_or(Error::Invalid("requested sector range"))?;
        Ok(BoundedReader { image: self, start, length, position: 0, remaining: byte_budget, deadline, cancelled })
    }

    /// Read at most 8 MiB of sectors, polling `cancelled` between bounded I/O chunks.
    pub fn read_sectors(&mut self, start: u64, count: u64, mut cancelled: impl FnMut() -> bool) -> Result<Vec<u8>, Error> {
        let end = start.checked_add(count).ok_or(Error::Invalid("requested sector range"))?;
        if end > self.index.metadata.declared_sectors {
            return Err(Error::Invalid("requested sector range"));
        }
        let byte_count = count.checked_mul(512).ok_or(Error::Limit("read bytes"))?;
        if byte_count > MAX_READ {
            return Err(Error::Limit("read bytes"));
        }
        let capacity = usize::try_from(byte_count).map_err(|_| Error::Limit("read bytes"))?;
        let mut result = Vec::with_capacity(capacity);
        let mut cursor = start;
        while cursor < end {
            if cancelled() {
                return Err(Error::Cancelled);
            }
            let position = self.index.runs.partition_point(|run| run.start <= cursor);
            let run = position.checked_sub(1).and_then(|index| self.index.runs.get(index)).ok_or(Error::Invalid("unmapped sector"))?;
            let run_end = run.start + run.sectors;
            if cursor >= run_end {
                return Err(Error::Invalid("unmapped sector"));
            }
            let take = (end - cursor).min(run_end - cursor);
            let offset = usize::try_from((cursor - run.start) * 512).map_err(|_| Error::Limit("run bytes"))?;
            let length = usize::try_from(take * 512).map_err(|_| Error::Limit("read bytes"))?;
            if run.kind == ZERO {
                result.resize(result.len() + length, 0);
            } else if matches!(run.kind, RAW | ZLIB) {
                let decoded_len = run.sectors.checked_mul(512).ok_or(Error::Limit("run bytes"))?;
                if decoded_len > MAX_RUN_BYTES || run.stored_len > MAX_RUN_BYTES {
                    return Err(Error::Limit("run bytes"));
                }
                if run.kind == RAW && run.stored_len != decoded_len {
                    return Err(Error::Invalid("raw run size"));
                }
                let file_offset = self.index.data_offset.checked_add(run.stored_offset).ok_or(Error::Invalid("stored run offset"))?;
                self.reader.seek(SeekFrom::Start(file_offset))?;
                let stored = read_exact_cancelled(&mut self.reader, run.stored_len, &mut cancelled)?;
                let decoded = if run.kind == RAW {
                    stored
                } else {
                    let mut decoder = ZlibDecoder::new(Cursor::new(stored));
                    let decoded = read_exact_cancelled(&mut decoder, decoded_len, &mut cancelled)?;
                    let mut extra = [0_u8; 1];
                    if decoder.read(&mut extra)? != 0 || decoder.total_in() != run.stored_len {
                        return Err(Error::Invalid("compressed run size"));
                    }
                    decoded
                };
                let slice = decoded.get(offset..offset + length).ok_or(Error::Invalid("decoded run range"))?;
                result.extend_from_slice(slice);
            } else {
                return Err(Error::Invalid("unsupported run type"));
            }
            cursor += take;
        }
        Ok(result)
    }
}

/// Byte-oriented, read-only view over a bounded sector range.
pub struct BoundedReader<R, F> {
    image: Image<R>,
    start: u64,
    length: u64,
    position: u64,
    remaining: u64,
    deadline: Instant,
    cancelled: F,
}

impl<R: Read + Seek, F: FnMut() -> bool> BoundedReader<R, F> {
    fn check(&mut self) -> io::Result<()> {
        if Instant::now() >= self.deadline {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "UDIF reader deadline exceeded"));
        }
        if (self.cancelled)() {
            return Err(io::Error::other("UDIF reader cancelled"));
        }
        Ok(())
    }
}

impl<R: Read + Seek, F: FnMut() -> bool> Read for BoundedReader<R, F> {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if output.is_empty() || self.position == self.length {
            return Ok(0);
        }
        self.check()?;
        if self.remaining == 0 {
            return Err(io::Error::other("UDIF reader byte budget exceeded"));
        }
        let amount = (output.len() as u64).min(self.length - self.position).min(self.remaining).min(64 * 1024);
        let offset = self.position % 512;
        let first = self.start + self.position / 512;
        let sectors = (offset + amount).div_ceil(512);
        let mut timed_out = false;
        let mut interrupted = false;
        let bytes = self
            .image
            .read_sectors(first, sectors, || {
                timed_out = Instant::now() >= self.deadline;
                interrupted = !timed_out && (self.cancelled)();
                timed_out || interrupted
            })
            .map_err(|error| {
                if timed_out {
                    io::Error::new(io::ErrorKind::TimedOut, "UDIF reader deadline exceeded")
                } else if interrupted {
                    io::Error::other("UDIF reader cancelled")
                } else {
                    io::Error::other(error)
                }
            })?;
        let offset = usize::try_from(offset).map_err(|_| io::Error::other("UDIF byte offset"))?;
        let amount = usize::try_from(amount).map_err(|_| io::Error::other("UDIF read size"))?;
        let slice = bytes.get(offset..offset + amount).ok_or_else(|| io::Error::other("UDIF byte range"))?;
        output[..amount].copy_from_slice(slice);
        self.position += amount as u64;
        self.remaining -= amount as u64;
        Ok(amount)
    }
}

impl<R: Read + Seek, F: FnMut() -> bool> Seek for BoundedReader<R, F> {
    fn seek(&mut self, position: SeekFrom) -> io::Result<u64> {
        self.check()?;
        let target = match position {
            SeekFrom::Start(value) => i128::from(value),
            SeekFrom::Current(value) => i128::from(self.position) + i128::from(value),
            SeekFrom::End(value) => i128::from(self.length) + i128::from(value),
        };
        if target < 0 || target > i128::from(self.length) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "UDIF seek outside range"));
        }
        self.position = u64::try_from(target).map_err(|_| io::Error::other("UDIF seek position"))?;
        Ok(self.position)
    }
}

fn read_exact_cancelled(reader: &mut impl Read, length: u64, cancelled: &mut impl FnMut() -> bool) -> Result<Vec<u8>, Error> {
    let length = usize::try_from(length).map_err(|_| Error::Limit("run bytes"))?;
    let mut result = vec![0_u8; length];
    for chunk in result.chunks_mut(64 * 1024) {
        let mut offset = 0;
        while offset < chunk.len() {
            if cancelled() {
                return Err(Error::Cancelled);
            }
            match reader.read(&mut chunk[offset..]) {
                Ok(0) => return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into()),
                Ok(read) => offset += read,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(error.into()),
            }
        }
    }
    Ok(result)
}

fn unique<'a>(value: &'a Value, key: &str) -> Result<&'a Value, Error> {
    let Value::Dict(entries) = value else {
        return Err(Error::Invalid("property-list dictionary"));
    };
    let mut matching = entries.iter().filter(|(name, _)| name == key);
    let (_, found) = matching.next().ok_or(Error::Invalid("missing property-list key"))?;
    if matching.next().is_some() {
        return Err(Error::Invalid("duplicate property-list key"));
    }
    Ok(found)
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
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use flate2::{Compression, write::ZlibEncoder};
    use std::io::{Cursor, Write};

    fn image(plist: &[u8]) -> Vec<u8> {
        image_with_data(&[0_u8; 16], plist, 10)
    }

    fn image_with_data(data: &[u8], plist: &[u8], sectors: u64) -> Vec<u8> {
        let mut bytes = data.to_vec();
        bytes.extend_from_slice(plist);
        let mut trailer = [0_u8; TRAILER_SIZE as usize];
        trailer[..4].copy_from_slice(b"koly");
        trailer[4..8].copy_from_slice(&4_u32.to_be_bytes());
        trailer[8..12].copy_from_slice(&512_u32.to_be_bytes());
        trailer[32..40].copy_from_slice(&(data.len() as u64).to_be_bytes());
        trailer[216..224].copy_from_slice(&(data.len() as u64).to_be_bytes());
        trailer[224..232].copy_from_slice(&(plist.len() as u64).to_be_bytes());
        trailer[492..500].copy_from_slice(&sectors.to_be_bytes());
        bytes.extend_from_slice(&trailer);
        bytes
    }

    fn plist(map: &str) -> String {
        format!(
            "<plist><dict><key>resource-fork</key><dict><key>blkx</key><array><dict><key>Data</key><data>{map}</data></dict></array></dict></dict></plist>"
        )
    }

    fn map_bytes() -> Vec<u8> {
        let mut bytes = vec![0_u8; MAP_HEADER + 2 * RUN_SIZE];
        bytes[..4].copy_from_slice(b"mish");
        bytes[4..8].copy_from_slice(&1_u32.to_be_bytes());
        bytes[16..24].copy_from_slice(&10_u64.to_be_bytes());
        bytes[200..204].copy_from_slice(&2_u32.to_be_bytes());
        bytes[MAP_HEADER..MAP_HEADER + 4].copy_from_slice(&1_u32.to_be_bytes());
        bytes[MAP_HEADER + 16..MAP_HEADER + 24].copy_from_slice(&10_u64.to_be_bytes());
        bytes[MAP_HEADER + RUN_SIZE..MAP_HEADER + RUN_SIZE + 4].copy_from_slice(&TERMINATOR.to_be_bytes());
        bytes
    }

    fn map() -> String {
        STANDARD.encode(map_bytes())
    }

    fn readable_parts() -> Result<(Vec<u8>, Vec<u8>), std::io::Error> {
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(&[0x5a; 512])?;
        let compressed = encoder.finish()?;
        let mut data = vec![0x31; 512];
        data.extend_from_slice(&compressed);
        let mut map = vec![0_u8; MAP_HEADER + 4 * RUN_SIZE];
        map[..4].copy_from_slice(b"mish");
        map[4..8].copy_from_slice(&1_u32.to_be_bytes());
        map[16..24].copy_from_slice(&3_u64.to_be_bytes());
        map[200..204].copy_from_slice(&4_u32.to_be_bytes());
        for (index, kind, start, offset, length) in [(0, RAW, 0_u64, 0_u64, 512_u64), (1, ZLIB, 1, 512, compressed.len() as u64), (2, ZERO, 2, 0, 0)]
        {
            let at = MAP_HEADER + index * RUN_SIZE;
            map[at..at + 4].copy_from_slice(&kind.to_be_bytes());
            map[at + 8..at + 16].copy_from_slice(&start.to_be_bytes());
            map[at + 16..at + 24].copy_from_slice(&1_u64.to_be_bytes());
            map[at + 24..at + 32].copy_from_slice(&offset.to_be_bytes());
            map[at + 32..at + 40].copy_from_slice(&length.to_be_bytes());
        }
        let last = MAP_HEADER + 3 * RUN_SIZE;
        map[last..last + 4].copy_from_slice(&TERMINATOR.to_be_bytes());
        Ok((data, map))
    }

    fn readable_image() -> Result<Vec<u8>, std::io::Error> {
        let (data, map) = readable_parts()?;
        Ok(image_with_data(&data, plist(&STANDARD.encode(map)).as_bytes(), 3))
    }

    fn checksummed_image() -> Result<Vec<u8>, std::io::Error> {
        let (data, mut map) = readable_parts()?;
        let mut hasher = crc32fast::Hasher::new();
        hasher.update(&[0x31; 512]);
        hasher.update(&[0x5a; 512]);
        hasher.update(&[0; 512]);
        let checksum = hasher.finalize();
        map[64..68].copy_from_slice(&CRC32.to_be_bytes());
        map[68..72].copy_from_slice(&32_u32.to_be_bytes());
        map[72..76].copy_from_slice(&checksum.to_be_bytes());
        let mut image = image_with_data(&data, plist(&STANDARD.encode(map)).as_bytes(), 3);
        let trailer = image.len() - 512;
        image[trailer + 352..trailer + 356].copy_from_slice(&CRC32.to_be_bytes());
        image[trailer + 356..trailer + 360].copy_from_slice(&32_u32.to_be_bytes());
        image[trailer + 360..trailer + 364].copy_from_slice(&crc32fast::hash(&checksum.to_be_bytes()).to_be_bytes());
        Ok(image)
    }

    #[test]
    fn verifies_crc32_and_detects_tampering_with_explicit_limits() -> Result<(), Box<dyn std::error::Error>> {
        let bytes = checksummed_image()?;
        let mut image = Image::open(Cursor::new(&bytes))?;
        image.verify_crc32(1536, || false)?;
        assert!(matches!(image.verify_crc32(1535, || false), Err(Error::Limit("verification budget"))));
        assert!(matches!(image.verify_crc32(1536, || true), Err(Error::Cancelled)));
        let mut altered = bytes.clone();
        altered[0] ^= 1;
        assert!(matches!(Image::open(Cursor::new(altered))?.verify_crc32(1536, || false), Err(Error::Invalid("block-map checksum mismatch"))));
        let mut altered = bytes;
        let trailer = altered.len() - 512;
        altered[trailer + 360] ^= 1;
        assert!(matches!(Image::open(Cursor::new(altered))?.verify_crc32(1536, || false), Err(Error::Invalid("master checksum mismatch"))));
        assert!(Image::open(Cursor::new(readable_image()?))?.verify_crc32(1536, || false).is_err());
        Ok(())
    }

    #[test]
    fn reads_raw_zlib_and_zero_sectors_with_bounds_and_cancellation() -> Result<(), Box<dyn std::error::Error>> {
        let mut image = Image::open(Cursor::new(readable_image()?))?;
        let bytes = image.read_sectors(0, 3, || false)?;
        assert_eq!(&bytes[..512], &[0x31; 512]);
        assert_eq!(&bytes[512..1024], &[0x5a; 512]);
        assert_eq!(&bytes[1024..], &[0_u8; 512]);
        assert_eq!(image.read_sectors(1, 1, || false)?, vec![0x5a; 512]);
        assert!(matches!(image.read_sectors(0, 1, || true), Err(Error::Cancelled)));
        assert!(image.read_sectors(2, 2, || false).is_err());
        Ok(())
    }

    #[test]
    fn bounded_byte_reader_handles_seeks_budget_deadline_and_cancellation() -> Result<(), Box<dyn std::error::Error>> {
        let deadline = Instant::now() + std::time::Duration::from_secs(30);
        let image = Image::open(Cursor::new(readable_image()?))?;
        let mut reader = image.bounded_reader(0, 3, 64, deadline, || false)?;
        reader.seek(SeekFrom::Start(500))?;
        let mut bytes = [0_u8; 32];
        reader.read_exact(&mut bytes)?;
        assert_eq!(&bytes[..12], &[0x31; 12]);
        assert_eq!(&bytes[12..], &[0x5a; 20]);
        reader.seek(SeekFrom::Start(1020))?;
        reader.read_exact(&mut bytes)?;
        assert_eq!(&bytes[..4], &[0x5a; 4]);
        assert_eq!(&bytes[4..], &[0_u8; 28]);
        assert!(reader.read(&mut bytes).is_err());
        assert!(reader.seek(SeekFrom::End(1)).is_err());

        let image = Image::open(Cursor::new(readable_image()?))?;
        let mut reader = image.bounded_reader(0, 1, 512, Instant::now(), || false)?;
        assert_eq!(reader.read(&mut bytes).err().map(|error| error.kind()), Some(io::ErrorKind::TimedOut));
        let image = Image::open(Cursor::new(readable_image()?))?;
        let mut reader = image.bounded_reader(0, 1, 512, deadline, || true)?;
        assert_eq!(reader.read_exact(&mut bytes).err().map(|error| error.kind()), Some(io::ErrorKind::Other));
        Ok(())
    }

    #[test]
    fn interrupted_io_still_polls_cancellation() {
        struct InterruptedReader;
        impl Read for InterruptedReader {
            fn read(&mut self, _buffer: &mut [u8]) -> io::Result<usize> {
                Err(io::Error::from(io::ErrorKind::Interrupted))
            }
        }
        let mut polls = 0;
        let result = read_exact_cancelled(&mut InterruptedReader, 1, &mut || {
            polls += 1;
            polls >= 3
        });
        assert!(matches!(result, Err(Error::Cancelled)));
    }

    #[test]
    fn refuses_unsafe_run_layouts_and_corrupt_compression() -> Result<(), Box<dyn std::error::Error>> {
        let mut corrupt = readable_image()?;
        corrupt[512] ^= 0xff;
        assert!(Image::open(Cursor::new(corrupt))?.read_sectors(1, 1, || false).is_err());
        let mut outside = map_bytes();
        outside[MAP_HEADER + 24..MAP_HEADER + 32].copy_from_slice(&u64::MAX.to_be_bytes());
        assert!(Image::open(Cursor::new(image(plist(&STANDARD.encode(outside)).as_bytes()))).is_err());
        let mut oversized = readable_image()?;
        let trailer = oversized.len() - 512;
        oversized[trailer + 492..trailer + 500].copy_from_slice(&100_000_u64.to_be_bytes());
        let mut image = Image::open(Cursor::new(oversized))?;
        assert!(matches!(image.read_sectors(0, MAX_READ / 512 + 1, || false), Err(Error::Limit("read bytes"))));
        Ok(())
    }

    #[test]
    fn rejects_overlaps_segments_unknown_types_and_trailing_data() -> Result<(), Box<dyn std::error::Error>> {
        let (data, map) = readable_parts()?;
        let pack = |data: &[u8], map: &[u8]| image_with_data(data, plist(&STANDARD.encode(map)).as_bytes(), 3);
        let second = MAP_HEADER + RUN_SIZE;
        let mut logical_overlap = map.clone();
        logical_overlap[second + 8..second + 16].copy_from_slice(&0_u64.to_be_bytes());
        assert!(Image::open(Cursor::new(pack(&data, &logical_overlap))).is_err());
        let mut stored_overlap = map.clone();
        stored_overlap[second + 24..second + 32].copy_from_slice(&511_u64.to_be_bytes());
        assert!(Image::open(Cursor::new(pack(&data, &stored_overlap))).is_err());
        let mut unknown = map.clone();
        unknown[second..second + 4].copy_from_slice(&0x8000_0007_u32.to_be_bytes());
        assert!(Image::open(Cursor::new(pack(&data, &unknown)))?.read_sectors(1, 1, || false).is_err());
        let mut empty_with_data = map.clone();
        empty_with_data[MAP_HEADER + 16..MAP_HEADER + 24].copy_from_slice(&0_u64.to_be_bytes());
        assert!(Image::open(Cursor::new(pack(&data, &empty_with_data))).is_err());
        let mut unknown_empty = empty_with_data;
        unknown_empty[MAP_HEADER..MAP_HEADER + 4].copy_from_slice(&0x8000_0007_u32.to_be_bytes());
        unknown_empty[MAP_HEADER + 32..MAP_HEADER + 40].copy_from_slice(&0_u64.to_be_bytes());
        assert!(Image::open(Cursor::new(pack(&data, &unknown_empty))).is_err());
        let mut segmented = pack(&data, &map);
        let trailer = segmented.len() - 512;
        segmented[trailer + 60..trailer + 64].copy_from_slice(&2_u32.to_be_bytes());
        assert!(Image::open(Cursor::new(segmented)).is_err());
        let mut trailing_data = data.clone();
        trailing_data.push(0);
        let mut trailing_map = map;
        trailing_map[second + 32..second + 40].copy_from_slice(&((data.len() - 512 + 1) as u64).to_be_bytes());
        assert!(Image::open(Cursor::new(pack(&trailing_data, &trailing_map)))?.read_sectors(1, 1, || false).is_err());
        Ok(())
    }

    #[test]
    fn observes_bounded_synthetic_metadata() -> Result<(), Error> {
        let result = inspect(Cursor::new(image(plist(&map()).as_bytes())))?;
        assert_eq!(result.data_fork_bytes, 16);
        assert_eq!(result.declared_uncompressed_bytes, 5120);
        assert_eq!(result.block_map_count, 1);
        assert_eq!(result.run_types.get(&1), Some(&1));
        Ok(())
    }

    #[test]
    fn refuses_malformed_run_tables() {
        let mut truncated = map_bytes();
        truncated.pop();
        assert!(inspect(Cursor::new(image(plist(&STANDARD.encode(truncated)).as_bytes()))).is_err());
        let mut huge = map_bytes();
        huge[200..204].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(matches!(inspect(Cursor::new(image(plist(&STANDARD.encode(huge)).as_bytes()))), Err(Error::Limit("run count"))));
        let mut overflow = map_bytes();
        overflow[MAP_HEADER + 8..MAP_HEADER + 16].copy_from_slice(&u64::MAX.to_be_bytes());
        assert!(inspect(Cursor::new(image(plist(&STANDARD.encode(overflow)).as_bytes()))).is_err());
        let mut no_terminator = map_bytes();
        no_terminator[MAP_HEADER + RUN_SIZE..MAP_HEADER + RUN_SIZE + 4].copy_from_slice(&1_u32.to_be_bytes());
        assert!(inspect(Cursor::new(image(plist(&STANDARD.encode(no_terminator)).as_bytes()))).is_err());
        let mut premature_terminator = map_bytes();
        premature_terminator[MAP_HEADER..MAP_HEADER + 4].copy_from_slice(&TERMINATOR.to_be_bytes());
        assert!(inspect(Cursor::new(image(plist(&STANDARD.encode(premature_terminator)).as_bytes()))).is_err());
    }

    #[test]
    fn refuses_tampered_ranges_and_ambiguous_metadata() {
        let good = image(plist(&map()).as_bytes());
        let trailer = good.len() - 512;
        let mut bad = good.clone();
        bad[trailer + 216..trailer + 224].copy_from_slice(&u64::MAX.to_be_bytes());
        assert!(inspect(Cursor::new(bad)).is_err());
        let mut overlap = good.clone();
        overlap[trailer + 216..trailer + 224].copy_from_slice(&0_u64.to_be_bytes());
        assert!(inspect(Cursor::new(overlap)).is_err());
        let mut huge = good.clone();
        huge[trailer + 492..trailer + 500].copy_from_slice(&u64::MAX.to_be_bytes());
        assert!(inspect(Cursor::new(huge)).is_err());
        assert!(inspect(Cursor::new(image(plist("bWlzaA==").as_bytes()))).is_err());
        let ambiguous = "<plist><dict><key>resource-fork</key><dict/><key>resource-fork</key><dict/></dict></plist>";
        assert!(inspect(Cursor::new(image(ambiguous.as_bytes()))).is_err());
        assert!(inspect(Cursor::new(b"short")).is_err());
    }

    #[test]
    fn refuses_excessive_map_count() {
        let entry = format!("<dict><key>Data</key><data>{}</data></dict>", map());
        let xml =
            format!("<plist><dict><key>resource-fork</key><dict><key>blkx</key><array>{}</array></dict></dict></plist>", entry.repeat(MAX_MAPS + 1));
        assert!(matches!(inspect(Cursor::new(image(xml.as_bytes()))), Err(Error::Limit("block-map count"))));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn reads_unsigned_native_dmg_metadata_without_mounting() -> Result<(), Box<dyn std::error::Error>> {
        let temp = tempfile::tempdir()?;
        let source = temp.path().join("source");
        std::fs::create_dir(&source)?;
        std::fs::write(source.join("fixture"), b"synthetic data")?;
        for format in ["UDZO", "UDRO"] {
            let path = temp.path().join(format!("{format}.dmg"));
            let output = std::process::Command::new("/usr/bin/hdiutil")
                .args(["create", "-quiet", "-srcfolder"])
                .arg(&source)
                .args(["-format", format])
                .arg(&path)
                .output()?;
            assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
            let metadata = inspect(std::fs::File::open(&path)?)?;
            assert!(metadata.block_map_count > 0);
            assert!(metadata.declared_sectors > 0);
            assert!(!metadata.run_types.is_empty());
            let output_path = temp.path().join(format!("{format}.cdr"));
            let output = std::process::Command::new("/usr/bin/hdiutil")
                .arg("convert")
                .arg(&path)
                .args(["-quiet", "-format", "UDTO", "-o"])
                .arg(&output_path)
                .output()?;
            assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
            let mut reference = std::fs::File::open(output_path)?;
            let mut portable = Image::open(std::fs::File::open(path)?)?;
            portable.verify_crc32(MAX_VERIFY_BYTES, || false)?;
            let expected_kind = if format == "UDZO" { ZLIB } else { RAW };
            let run = portable.index.runs.iter().find(|run| run.kind == expected_kind).ok_or("missing expected run")?;
            let probes = [run.start, run.start + run.sectors - 1];
            for sector in probes {
                reference.seek(SeekFrom::Start(sector * 512))?;
                let mut expected = [0_u8; 512];
                reference.read_exact(&mut expected)?;
                assert_eq!(portable.read_sectors(sector, 1, || false)?, expected);
            }
        }
        Ok(())
    }
}
