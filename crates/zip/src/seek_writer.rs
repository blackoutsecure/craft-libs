//! A ZIP writer whose output can be a seekable file rather than an in-memory buffer.

use std::io::{Read, Seek, Write};

use crate::Error;

/// Writes stored ZIP entries to a caller-owned seekable output.
///
/// The caller controls output permissions, cleanup, and publication. After any failed entry the
/// writer is poisoned and cannot be finished, so a partial archive cannot be mistaken for success.
pub struct SeekWriter<W: Write + Seek> {
    zip: zip::ZipWriter<W>,
    failed: bool,
}

impl<W: Write + Seek> SeekWriter<W> {
    pub fn new(output: W) -> Self {
        Self { zip: zip::ZipWriter::new(output), failed: false }
    }

    /// Stream one entry. The reader must contain exactly `expected_size` bytes.
    ///
    /// At most one byte beyond the expected size is read to detect a growing or invalid source.
    pub fn add_stored(&mut self, name: &str, input: &mut impl Read, expected_size: u64) -> Result<(), Error> {
        if self.failed {
            return Err(Error::Write("the archive is already invalid".into()));
        }
        let Some(limit) = expected_size.checked_add(1) else {
            self.failed = true;
            return Err(Error::Write("entry size is too large to verify".into()));
        };
        let options = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored)
            .last_modified_time(zip::DateTime::default())
            .large_file(expected_size >= u64::from(u32::MAX) / 2);
        if let Err(error) = self.zip.start_file(name, options) {
            self.failed = true;
            return Err(Error::Write(format!("{name}: {error}")));
        }
        let written = std::io::copy(&mut input.take(limit), &mut self.zip).map_err(|error| {
            self.failed = true;
            Error::Write(format!("{name}: {error}"))
        })?;
        if written != expected_size {
            self.failed = true;
            return Err(Error::Write(format!("{name}: entry size changed while writing")));
        }
        Ok(())
    }

    /// Finish the archive and return the output. A failed entry prevents successful finalization.
    pub fn finish(self) -> Result<W, Error> {
        if self.failed {
            return Err(Error::Write("the archive is already invalid".into()));
        }
        self.zip.finish().map_err(|error| Error::Write(error.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn stored_entries_are_streamed_and_reproducible() -> Result<(), Box<dyn std::error::Error>> {
        let write = || -> Result<Vec<u8>, Error> {
            let mut writer = SeekWriter::new(Cursor::new(Vec::new()));
            writer.add_stored("first", &mut Cursor::new(b"hello"), 5)?;
            writer.add_stored("empty", &mut Cursor::new(b""), 0)?;
            Ok(writer.finish()?.into_inner())
        };
        let bytes = write()?;
        assert_eq!(bytes, write()?);
        let mut archive = crate::Archive::open(&bytes, crate::Limits { max_entries: 2, max_total_bytes: 5 })?;
        assert_eq!(archive.read("first", 5)?.as_deref(), Some(b"hello".as_slice()));
        assert_eq!(archive.read("empty", 0)?.as_deref(), Some(b"".as_slice()));
        Ok(())
    }

    #[test]
    fn size_mismatch_and_duplicate_entry_poison_the_writer() -> Result<(), Box<dyn std::error::Error>> {
        for (contents, size) in [(b"small".as_slice(), 6), (b"larger".as_slice(), 5)] {
            let mut writer = SeekWriter::new(Cursor::new(Vec::new()));
            assert!(writer.add_stored("file", &mut Cursor::new(contents), size).is_err());
            assert!(writer.finish().is_err());
        }
        let mut writer = SeekWriter::new(Cursor::new(Vec::new()));
        writer.add_stored("same", &mut Cursor::new(b"x"), 1)?;
        assert!(writer.add_stored("same", &mut Cursor::new(b"x"), 1).is_err());
        assert!(writer.finish().is_err());
        Ok(())
    }
}
