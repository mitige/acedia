#![forbid(unsafe_code)]
//! Reader for the export writer's single-disk, classic zip subset. No path
//! from a member is ever used for a filesystem operation. Check directory
//! allocation bounds before parsing records, and stream bodies to a visitor.

use crate::{Limits, Report};
use flate2::{Crc, Decompress, FlushDecompress, Status};
use sha2::{Digest, Sha256};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

type Checked<T> = Result<T, &'static str>;
const BLOCK: usize = 32 * 1024;
const CHANGED: &str = "archive changed or became unreadable during verification";
const BAD_DIR: &str = "invalid zip central directory";
const BAD_LOCAL: &str = "local zip record differs from the central directory";
const ZIP64: &str = "unsupported zip64 archive";
const SIZE: &str = "entry does not match its declared uncompressed size";

// A second pass on an open descriptor can see different bytes. Bind each
// block to the same pass that calculated the independent archive digest.
pub(super) struct Source {
    file: File,
    size: u64,
    hashes: Vec<[u8; 32]>,
    cached: Option<usize>,
    block: Vec<u8>,
    changed: bool,
}

impl Source {
    pub fn open(path: &Path, limits: Limits, report: &mut Report) -> Checked<Self> {
        let mut options = OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use rustix::fs::OFlags;
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags((OFlags::NOFOLLOW | OFlags::NONBLOCK).bits() as i32);
        }
        if !path
            .symlink_metadata()
            .map_err(|_| "cannot open archive")?
            .is_file()
        {
            return Err("archive must be a regular file");
        }
        let mut file = options.open(path).map_err(|_| "cannot open archive")?;
        let meta = file.metadata().map_err(|_| "cannot stat archive")?;
        if !meta.is_file() {
            return Err("archive must be a regular file");
        }
        let size = meta.len();
        if size > limits.max_archive_bytes as u64 {
            return Err("archive exceeds the byte limit");
        }
        let mut block = vec![0; BLOCK];
        let mut hashes = Vec::new();
        let mut hasher = Sha256::new();
        let mut remaining = size;
        while remaining != 0 {
            let n = remaining.min(BLOCK as u64) as usize;
            file.read_exact(&mut block[..n]).map_err(|_| CHANGED)?;
            hasher.update(&block[..n]);
            hashes.push(Sha256::digest(&block[..n]).into());
            remaining -= n as u64;
        }
        if file.read(&mut block[..1]).map_err(|_| CHANGED)? != 0 {
            return Err(CHANGED);
        }
        report.sha256 = format!("{:x}", hasher.finalize());
        report.archive_bytes = size;
        Ok(Self {
            file,
            size,
            hashes,
            cached: None,
            block,
            changed: false,
        })
    }

    pub fn finish(&self) -> Checked<()> {
        if self.changed || self.file.metadata().map_err(|_| CHANGED)?.len() != self.size {
            return Err(CHANGED);
        }
        Ok(())
    }

    // Return up to `len` contiguous bytes without crossing a block boundary.
    fn part(&mut self, at: u64, len: u64) -> Checked<&[u8]> {
        if len == 0 {
            return Ok(&[]);
        }
        if self.changed || at >= self.size || len > self.size - at {
            return Err("entry extends past the end of the zip");
        }
        let index = (at / BLOCK as u64) as usize;
        if self.cached != Some(index) {
            let start = index as u64 * BLOCK as u64;
            let n = (self.size - start).min(BLOCK as u64) as usize;
            let buf = &mut self.block[..n];
            if self.file.seek(SeekFrom::Start(start)).is_err()
                || self.file.read_exact(buf).is_err()
                || <[u8; 32]>::from(Sha256::digest(&*buf)) != self.hashes[index]
            {
                self.changed = true;
                return Err(CHANGED);
            }
            self.cached = Some(index);
        }
        let offset = (at % BLOCK as u64) as usize;
        Ok(&self.block[offset..offset + (len as usize).min(BLOCK - offset)])
    }

    // Only metadata is gathered. The largest call is bounded by 512 bytes
    // per admitted central directory record, never by a body size.
    fn metadata(&mut self, mut at: u64, length: usize) -> Checked<Vec<u8>> {
        let mut bytes = Vec::with_capacity(length);
        while bytes.len() < length {
            let part = self.part(at, (length - bytes.len()) as u64)?;
            bytes.extend_from_slice(part);
            at += part.len() as u64;
        }
        Ok(bytes)
    }

    pub fn directory(&mut self, limits: Limits) -> Checked<Vec<Entry>> {
        const END: usize = 22;
        let tail_len = self.size.min((END + 65_535 + 20) as u64) as usize;
        let tail = self.metadata(self.size - tail_len as u64, tail_len)?;
        let at = tail
            .windows(END)
            .rposition(|w| w.starts_with(b"PK\x05\x06"))
            .ok_or("not a zip archive: missing end record")?;
        let end = &tail[at..];
        if end.len() != END + u16_at(end, 20) as usize {
            return Err("unsupported zip: bytes after the end record");
        }
        let count = u16_at(end, 10);
        let length = u32_at(end, 12);
        let start = u32_at(end, 16);
        if count == u16::MAX
            || length == u32::MAX
            || start == u32::MAX
            || (at >= 20 && tail[at - 20..].starts_with(b"PK\x06\x07"))
        {
            return Err(ZIP64);
        }
        if u32_at(end, 4) != 0 || u16_at(end, 8) != count {
            return Err("unsupported multi-disk zip archive");
        }
        if i64::from(count) > limits.max_entries {
            return Err("archive exceeds the entry limit");
        }
        let start = u64::from(start);
        if start + u64::from(length) != self.size - end.len() as u64
            || length > u32::from(count) * 512
        {
            return Err(BAD_DIR);
        }
        let directory = self.metadata(start, length as usize)?;
        let mut cursor = &directory[..];
        let mut entries = Vec::with_capacity(usize::from(count));
        for _ in 0..count {
            let (entry, rest) = Entry::parse(cursor)?;
            entries.push(entry);
            cursor = rest;
        }
        if !cursor.is_empty() {
            return Err(BAD_DIR);
        }
        // Bound each member by the next local header even if the directory
        // order differs. Overlapping records must not multiply the read budget.
        let mut offsets: Vec<_> = (0..entries.len()).collect();
        offsets.sort_unstable_by_key(|i| entries[*i].start);
        let mut boundary = start;
        for index in offsets.into_iter().rev() {
            let entry = &mut entries[index];
            if entry.start + 30 + entry.packed > boundary {
                return Err(BAD_DIR);
            }
            entry.end = boundary;
            boundary = entry.start;
        }
        if boundary != 0 {
            return Err("unsupported zip: data before the first local record");
        }
        Ok(entries)
    }

    fn data_offset(&mut self, e: &Entry) -> Checked<u64> {
        let local = self.metadata(e.start, 30)?;
        if !local.starts_with(b"PK\x03\x04")
            || u16_at(&local, 6) != e.flags
            || u16_at(&local, 8) != e.method
            || u16_at(&local, 26) as usize != e.name.len()
        {
            return Err(BAD_LOCAL);
        }
        let variable = e.name.len() + u16_at(&local, 28) as usize;
        let offset = e.start + 30 + variable as u64;
        let end = offset + e.packed;
        if end > e.end {
            return Err(BAD_LOCAL);
        }
        let tail = self.metadata(e.start + 30, variable)?;
        let (name, extra) = tail.split_at(e.name.len());
        if name != e.name {
            return Err(BAD_LOCAL);
        }
        check_extra(extra, name)?;
        let descriptor = e.flags & 8 != 0;
        for (i, field) in [e.crc, e.packed as u32, e.size as u32]
            .into_iter()
            .enumerate()
        {
            let actual = u32_at(&local, 14 + i * 4);
            if actual != field && !(descriptor && actual == 0) {
                return Err(BAD_LOCAL);
            }
        }
        match (descriptor, e.end - end) {
            (false, 0) => (),
            (true, n @ (12 | 16)) => {
                let desc = self.metadata(end, n as usize)?;
                if n == 16 && !desc.starts_with(b"PK\x07\x08") {
                    return Err(BAD_LOCAL);
                }
                let data = &desc[desc.len() - 12..];
                if u32_at(data, 0) != e.crc
                    || u64::from(u32_at(data, 4)) != e.packed
                    || u64::from(u32_at(data, 8)) != e.size
                {
                    return Err(BAD_LOCAL);
                }
            }
            _ => return Err(BAD_LOCAL),
        }
        Ok(offset)
    }

    pub fn visit(&mut self, entry: &Entry, mut consume: impl FnMut(&[u8])) -> Checked<()> {
        if entry.flags & !(0x800 | 8 | 6) != 0 {
            return Err("unsupported encryption or zip flags");
        }
        let start = self.data_offset(entry)?;
        let mut crc = Crc::new();
        let mut put = |bytes: &[u8]| {
            crc.update(bytes);
            consume(bytes);
        };
        match entry.method {
            0 if entry.size == entry.packed => {
                let mut pos = 0;
                while pos < entry.size {
                    let bytes = self.part(start + pos, entry.size - pos)?;
                    put(bytes);
                    pos += bytes.len() as u64;
                }
            }
            0 => return Err(SIZE),
            8 => self.inflate(start, entry, put)?,
            _ => return Err("unsupported zip compression method"),
        }
        if crc.sum() != entry.crc {
            return Err("zip crc-32 does not match the entry data");
        }
        Ok(())
    }

    fn inflate(&mut self, start: u64, entry: &Entry, mut put: impl FnMut(&[u8])) -> Checked<()> {
        let mut decoder = Decompress::new(false);
        let mut buf = [0; BLOCK];
        loop {
            let before = decoder.total_in();
            let written = decoder.total_out();
            let input = self.part(start + before, entry.packed - before)?;
            // One surplus byte detects a dishonest size without inflating the rest.
            let cap = (entry.size + 1 - written).min(BLOCK as u64) as usize;
            let status = decoder
                .decompress(input, &mut buf[..cap], FlushDecompress::None)
                .map_err(|_| "invalid deflate stream")?;
            if decoder.total_out() > entry.size {
                return Err(SIZE);
            }
            let produced = (decoder.total_out() - written) as usize;
            put(&buf[..produced]);
            if status == Status::StreamEnd {
                if decoder.total_in() != entry.packed || decoder.total_out() != entry.size {
                    return Err(SIZE);
                }
                return Ok(());
            }
            if produced == 0 && before == decoder.total_in() {
                return Err("incomplete deflate stream");
            }
        }
    }
}

pub(super) struct Entry {
    pub name: Vec<u8>,
    pub size: u64,
    packed: u64,
    start: u64,
    end: u64,
    crc: u32,
    method: u16,
    flags: u16,
    system: u8,
    attributes: u32,
}

impl Entry {
    fn parse(record: &[u8]) -> Checked<(Self, &[u8])> {
        if record.len() < 46 || !record.starts_with(b"PK\x01\x02") || u16_at(record, 34) != 0 {
            return Err(BAD_DIR);
        }
        let name_end = 46 + u16_at(record, 28) as usize;
        let extra_end = name_end + u16_at(record, 30) as usize;
        let end = extra_end + u16_at(record, 32) as usize;
        let rest = record.get(end..).ok_or(BAD_DIR)?;
        let name = &record[46..name_end];
        check_extra(&record[name_end..extra_end], name)?;
        let packed = u32_at(record, 20);
        let size = u32_at(record, 24);
        let start = u32_at(record, 42);
        if [packed, size, start].contains(&u32::MAX) {
            return Err(ZIP64);
        }
        Ok((
            Self {
                name: name.into(),
                size: size.into(),
                packed: packed.into(),
                start: start.into(),
                end: 0,
                crc: u32_at(record, 16),
                method: u16_at(record, 10),
                flags: u16_at(record, 8),
                system: record[5],
                attributes: u32_at(record, 38),
            },
            rest,
        ))
    }

    pub fn valid_type(&self, directory: bool) -> bool {
        if matches!(self.system, 3 | 19) {
            match (self.attributes >> 16) & 0o170000 {
                0 => (),
                0o040000 => return directory,
                0o100000 => return !directory,
                _ => return false,
            }
        }
        self.attributes & 0x08 == 0 && (directory || self.attributes & 0x10 == 0)
    }
}

fn check_extra(mut bytes: &[u8], name: &[u8]) -> Checked<()> {
    while !bytes.is_empty() {
        if bytes.len() < 4 {
            return Err(BAD_DIR);
        }
        let end = 4 + u16_at(bytes, 2) as usize;
        let value = bytes.get(4..end).ok_or(BAD_DIR)?;
        match u16_at(bytes, 0) {
            1 => return Err(ZIP64),
            0x7075 if value.get(5..) != Some(name) => return Err("ambiguous zip entry name"),
            _ => (),
        }
        bytes = &bytes[end..];
    }
    Ok(())
}

// Only used for fields inside fixed records after their minimum size check.
fn u16_at(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([b[at], b[at + 1]])
}
fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::NamedTempFile;

    #[test]
    fn archive_reads_are_bound_to_the_initial_sha256_pass() {
        let mut file = NamedTempFile::new().unwrap();
        file.write_all(&vec![0; BLOCK * 2 + 1]).unwrap();
        let mut source =
            Source::open(file.path(), Limits::default(), &mut Report::default()).unwrap();
        assert_eq!(source.part(0, 1).unwrap(), [0]);
        file.seek(SeekFrom::Start(0)).unwrap();
        file.write_all(&[1]).unwrap();
        // A hit returns the original bytes. After eviction a re-read must
        // refuse the modified block, even though its size is unchanged.
        assert_eq!(source.part(0, 1).unwrap(), [0]);
        assert_eq!(source.part(BLOCK as u64, 1).unwrap(), [0]);
        assert_eq!(source.part(0, 1), Err(CHANGED));
        assert_eq!(source.finish(), Err(CHANGED));
        let source = Source::open(file.path(), Limits::default(), &mut Report::default()).unwrap();
        file.as_file().set_len(10).unwrap();
        assert_eq!(source.finish(), Err(CHANGED));
    }
}
