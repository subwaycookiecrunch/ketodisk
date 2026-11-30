use super::Candidate;
use crate::apfs::{self, Stat};
use std::fs::File;
use std::io;
use std::os::unix::fs::FileExt;

pub const PAGE: u64 = 4096;
const SAMPLE_SPACING: u64 = 1024 * 1024;

pub struct Reader {
    file: File,
    expected: Stat,
}

impl Reader {
    pub fn open(candidate: &Candidate) -> io::Result<Self> {
        let reader = Self {
            file: apfs::open_read(&candidate.path)?,
            expected: candidate.stat,
        };
        reader.verify()?;
        Ok(reader)
    }

    pub fn verify(&self) -> io::Result<()> {
        let current = apfs::stat_fd(&self.file)?;
        if current.is_dataless
            || current.is_immutable
            || current.nlink != 1
            || !current.same_version(&self.expected)
        {
            return Err(io::Error::from_raw_os_error(libc::ESTALE));
        }
        Ok(())
    }

    pub fn read_exact_at(&self, mut buffer: &mut [u8], mut offset: u64) -> io::Result<()> {
        while !buffer.is_empty() {
            self.verify()?;
            match self.file.read_at(buffer, offset) {
                Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
                Ok(count) => {
                    buffer = &mut buffer[count..];
                    offset += count as u64;
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }
}

pub fn sample_offsets(size: u64, window: u64) -> Vec<u64> {
    let end = size.saturating_sub(window);
    let mut offsets = vec![0, end / 2, end];
    offsets.dedup();
    offsets
}

pub fn partial(candidate: &Candidate) -> io::Result<blake3::Hash> {
    let reader = Reader::open(candidate)?;
    let mut hash = blake3::Hasher::new();
    let mut buffer = vec![0; candidate.stat.size.min(PAGE) as usize];
    for offset in sample_offsets(candidate.stat.size, PAGE) {
        reader.read_exact_at(&mut buffer, offset)?;
        hash.update(&buffer);
    }
    reader.verify()?;
    Ok(hash.finalize())
}

pub fn full(candidate: &Candidate) -> io::Result<blake3::Hash> {
    let reader = Reader::open(candidate)?;
    let mut hash = blake3::Hasher::new();
    let mut buffer = vec![0; 256 * 1024];
    let mut offset = 0;
    while offset < candidate.stat.size {
        let count = (candidate.stat.size - offset).min(buffer.len() as u64) as usize;
        reader.read_exact_at(&mut buffer[..count], offset)?;
        hash.update(&buffer[..count]);
        offset += count as u64;
    }
    reader.verify()?;
    Ok(hash.finalize())
}

pub fn aligned_samples(candidate: &Candidate) -> io::Result<Vec<(u64, blake3::Hash)>> {
    let reader = Reader::open(candidate)?;
    let mut bytes = [0; PAGE as usize];
    let mut signatures = Vec::new();
    for offset in (0..candidate.stat.size / PAGE * PAGE).step_by(SAMPLE_SPACING as usize) {
        reader.read_exact_at(&mut bytes, offset)?;
        signatures.push((offset, blake3::hash(&bytes)));
    }
    reader.verify()?;
    Ok(signatures)
}
