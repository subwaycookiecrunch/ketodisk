use super::ensure_current;
use crate::apfs;
use crate::scanner::{fingerprint, Candidate};
use rayon::prelude::*;
use std::collections::{BTreeMap, HashMap};
use std::{io, path::Path};

pub(super) fn clusters(candidates: &[Candidate]) -> (Vec<Vec<usize>>, Vec<(usize, io::Error)>) {
    let mut sizes = BTreeMap::<_, Vec<_>>::new();
    for (id, candidate) in candidates.iter().enumerate() {
        sizes
            .entry((candidate.stat.dev, candidate.stat.size))
            .or_default()
            .push(id);
    }
    let groups: Vec<_> = sizes
        .into_values()
        .filter(|group| group.len() > 1)
        .collect();
    let mut clusters = Vec::new();
    let mut errors = Vec::new();
    for entries in groups {
        let (partial, failed) = group_by_hash(candidates, entries, fingerprint::partial);
        errors.extend(failed);
        for group in partial {
            let (full, failed) = group_by_hash(candidates, group, fingerprint::full);
            clusters.extend(full);
            errors.extend(failed);
        }
    }
    clusters.sort_unstable_by_key(|group| group[0]);
    (clusters, errors)
}

type HashGroups = (Vec<Vec<usize>>, Vec<(usize, io::Error)>);

fn group_by_hash(
    candidates: &[Candidate],
    group: Vec<usize>,
    hash: fn(&Candidate) -> io::Result<blake3::Hash>,
) -> HashGroups {
    let records: Vec<_> = group
        .into_par_iter()
        .map(|id| (id, hash(&candidates[id])))
        .collect();
    let mut hashes = HashMap::<_, Vec<_>>::new();
    let mut errors = Vec::new();
    for (id, fingerprint) in records {
        match fingerprint {
            Ok(fingerprint) => hashes.entry(fingerprint).or_default().push(id),
            Err(error) => errors.push((id, error)),
        }
    }
    (
        hashes
            .into_values()
            .filter(|group| group.len() > 1)
            .collect(),
        errors,
    )
}

/// Create an exact APFS clone of an input that still matches its scan identity.
pub fn stage(candidate: &Candidate, path: &Path) -> io::Result<()> {
    ensure_current(candidate)?;
    apfs::clone_to_new_stage(&candidate.path, path)?;
    ensure_current(candidate)
}
