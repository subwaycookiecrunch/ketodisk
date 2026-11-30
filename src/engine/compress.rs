use super::ensure_current;
use crate::apfs;
use crate::scanner::{
    fingerprint::{self, Reader, PAGE},
    Candidate,
};
use std::{io, path::Path};

const SAMPLE: u64 = 64 * 1024;
const INLINE_LIMIT: u64 = 3800;
const MIN_SAVING: u64 = 16 * 1024;

pub(super) fn probe(candidate: &Candidate) -> io::Result<Option<u64>> {
    let size = candidate.stat.size;
    let before = super::allocated(candidate);
    let chunks = size.div_ceil(SAMPLE);
    if candidate.stat.is_compressed
        || before < MIN_SAVING
        || size + chunks + (chunks + 1) * 4 > u32::MAX as u64
    {
        return Ok(None);
    }
    let reader = Reader::open(candidate)?;
    let length = size.min(SAMPLE) as usize;
    let mut sample = vec![0; length];
    let mut encoded = 0u64;
    let offsets = fingerprint::sample_offsets(size, SAMPLE);
    for offset in &offsets {
        reader.read_exact_at(&mut sample, *offset)?;
        encoded += apfs::lzfse_block_size(&sample)? as u64;
    }
    reader.verify()?;

    let estimated = if chunks == 1 && encoded < size && encoded <= INLINE_LIMIT {
        0
    } else {
        let sampled = offsets.len() as u64 * length as u64;
        let payload = (u128::from(encoded) * u128::from(size)).div_ceil(u128::from(sampled)) as u64;
        (payload + (chunks + 1) * 4).div_ceil(PAGE) * PAGE
    };
    Ok(worthwhile(before, estimated).then_some(estimated))
}

fn worthwhile(before: u64, after: u64) -> bool {
    before.saturating_sub(after) >= MIN_SAVING.max(before.div_ceil(10))
}

/// Write an APFS-compressed representation into the caller's empty stage.
pub fn stage(candidate: &Candidate, path: &Path) -> io::Result<()> {
    ensure_current(candidate)?;
    super::profile::COMPRESSION.measure(|| apfs::compress_to_empty_stage(&candidate.path, path))?;
    ensure_current(candidate)?;
    measured_gain(candidate, apfs::stat(path)?).map(|_| ())
}

pub(super) fn prepare(candidate: &Candidate, path: &Path) -> io::Result<()> {
    ensure_current(candidate)?;
    super::profile::COMPRESSION.measure(|| apfs::prepare_compression(&candidate.path, path))?;
    ensure_current(candidate)
}

pub(super) fn measured_gain(candidate: &Candidate, after: apfs::Stat) -> io::Result<u64> {
    let before_bytes = super::allocated(candidate);
    let Some(allocation) = after.allocation else {
        return Err(io::Error::other(
            "APFS allocation unavailable for compressed stage",
        ));
    };
    let Some(after_bytes) = allocation.data_allocated else {
        return Err(io::Error::other(
            "APFS fork allocation unavailable for compressed stage",
        ));
    };
    if !after.is_compressed
        || allocation.private_size >= before_bytes
        || !worthwhile(
            before_bytes,
            after_bytes.max(after.blocks.saturating_mul(512)),
        )
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "compressed stage did not save the required APFS allocation",
        ));
    }
    Ok(before_bytes - after_bytes.max(after.blocks.saturating_mul(512)))
}
