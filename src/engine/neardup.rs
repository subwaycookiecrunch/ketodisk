use super::{allocated, ensure_current};
use crate::apfs;
use crate::scanner::{
    fingerprint::{self, Reader, PAGE},
    Candidate,
};
use std::collections::{BTreeMap, HashMap};
use std::io;
use std::ops::Range;
use std::os::unix::fs::FileExt;
use std::path::Path;

const ANCHORS_PER_SIGNATURE: usize = 8;
const CONFIRMATIONS_PER_FILE: usize = 4;
const BUFFER_SIZE: usize = 256 * 1024;

#[derive(Debug)]
pub struct Edit {
    pub target: usize,
    pub ranges: Vec<Range<u64>>,
    pub allocated_bytes: u64,
}

type Suggestions = (BTreeMap<usize, Vec<Edit>>, Vec<(usize, io::Error)>);

pub(super) fn suggestions(
    candidates: &[Candidate],
    available: &[bool],
    min_size: u64,
) -> Suggestions {
    let mut order: Vec<_> = candidates
        .iter()
        .enumerate()
        .filter(|(id, file)| {
            available[*id] && !file.stat.is_compressed && file.stat.size >= min_size
        })
        .map(|(id, _)| id)
        .collect();
    order.sort_unstable_by_key(|id| (candidates[*id].stat.size, *id));

    let mut index = HashMap::<(u64, u64, blake3::Hash), Vec<usize>>::new();
    let mut sample_counts = vec![0; candidates.len()];
    let mut edits = BTreeMap::<_, Vec<_>>::new();
    let mut errors = Vec::new();
    for id in order {
        let candidate = &candidates[id];
        let keys = match fingerprint::aligned_samples(candidate) {
            Ok(keys) => keys,
            Err(error) => {
                errors.push((id, error));
                continue;
            }
        };
        let mut matches = HashMap::<_, usize>::new();
        sample_counts[id] = keys.len();
        for (offset, hash) in keys {
            let anchors = index.entry((candidate.stat.dev, offset, hash)).or_default();
            for &base in anchors.iter() {
                *matches.entry(base).or_default() += 1;
            }
            if anchors.len() < ANCHORS_PER_SIGNATURE {
                anchors.push(id);
            }
        }
        let mut shortlist: Vec<_> = matches
            .into_iter()
            .filter(|(base, count)| *count >= sample_counts[*base].div_ceil(5))
            .collect();
        shortlist.sort_unstable_by_key(|&(base, count)| (std::cmp::Reverse(count), base));
        for (base, _) in shortlist.into_iter().take(CONFIRMATIONS_PER_FILE) {
            match difference(&candidates[base], candidate) {
                Ok(ranges) if !ranges.is_empty() => {
                    let allocated_bytes = ranges
                        .iter()
                        .map(|r| (r.end - r.start).div_ceil(PAGE) * PAGE)
                        .sum();
                    if allocated_bytes < allocated(candidate) {
                        edits.entry(base).or_default().push(Edit {
                            target: id,
                            ranges,
                            allocated_bytes,
                        });
                    }
                }
                Ok(_) => {}
                Err(error) => errors.push((id, error)),
            }
        }
    }
    (edits, errors)
}

fn append_page(ranges: &mut Vec<Range<u64>>, start: u64, end: u64) {
    if let Some(last) = ranges.last_mut() {
        if last.end == start {
            last.end = end;
            return;
        }
    }
    ranges.push(start..end);
}

fn difference(base: &Candidate, target: &Candidate) -> io::Result<Vec<Range<u64>>> {
    let source = Reader::open(base)?;
    let destination = Reader::open(target)?;
    let mut before = vec![0; BUFFER_SIZE];
    let mut after = vec![0; BUFFER_SIZE];
    let mut ranges = Vec::new();
    for offset in (0..target.stat.size).step_by(BUFFER_SIZE) {
        let end = (offset + BUFFER_SIZE as u64).min(target.stat.size);
        let target_count = (end - offset) as usize;
        let base_count = (base.stat.size.min(end).saturating_sub(offset)) as usize;
        source.read_exact_at(&mut before[..base_count], offset)?;
        destination.read_exact_at(&mut after[..target_count], offset)?;
        for start in (0..target_count).step_by(PAGE as usize) {
            let end = (start + PAGE as usize).min(target_count);
            if end > base_count || before[start..end] != after[start..end] {
                append_page(&mut ranges, offset + start as u64, offset + end as u64);
            }
        }
    }
    source.verify()?;
    destination.verify()?;
    Ok(ranges)
}

/// Create a clone and rewrite only the confirmed differing ranges.
pub fn stage(base: &Candidate, target: &Candidate, edit: &Edit, path: &Path) -> io::Result<()> {
    if base.stat.is_compressed || base.stat.dev != target.stat.dev {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    super::dedupe::stage(base, path)?;
    patch_stage(target, edit, path)
}

pub(super) fn patch_stage(target: &Candidate, edit: &Edit, path: &Path) -> io::Result<()> {
    let reader = Reader::open(target)?;
    let output = apfs::open_stage_write(path)?;
    let mut buffer = vec![0; BUFFER_SIZE];
    for range in &edit.ranges {
        for offset in (range.start..range.end).step_by(BUFFER_SIZE) {
            let count = (range.end - offset).min(BUFFER_SIZE as u64) as usize;
            reader.read_exact_at(&mut buffer[..count], offset)?;
            output.write_all_at(&buffer[..count], offset)?;
        }
    }
    output.set_len(target.stat.size)?;
    output.sync_all()?;
    reader.verify()?;
    ensure_current(target)
}
