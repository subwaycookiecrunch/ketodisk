pub mod apply;
pub mod compress;
pub mod dedupe;
pub(crate) mod durability;
pub mod neardup;
mod open_files;
pub mod profile;
pub mod recovery;

use crate::apfs;
use crate::scanner::{Candidate, Scan};
use rayon::prelude::*;
use std::io;

#[derive(Clone, Copy, Debug)]
pub struct Options {
    pub compress: bool,
    pub dedupe: bool,
    pub near_dup: bool,
    pub near_dup_min_size: u64,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            compress: true,
            dedupe: true,
            near_dup: true,
            near_dup_min_size: 4 * 1024 * 1024,
        }
    }
}

#[derive(Debug)]
pub enum Strategy {
    Exact {
        canonical: usize,
        members: Vec<usize>,
        compress: bool,
    },
    Near {
        base: usize,
        edits: Vec<neardup::Edit>,
    },
    Compression {
        target: usize,
    },
}

#[derive(Debug)]
pub struct Group {
    pub strategy: Strategy,
    pub baseline: u64,
    pub estimated: u64,
}

impl Group {
    pub fn estimated_savings(&self) -> u64 {
        self.baseline - self.estimated
    }
}

#[derive(Debug, Default)]
pub struct Plan {
    pub groups: Vec<Group>,
    pub issues: Vec<(usize, io::Error)>,
    pub incompressible: Vec<usize>,
}

pub fn plan(scan: &Scan, options: Options) -> Plan {
    let candidates = &scan.candidates;
    let mut plan = Plan::default();
    let mut available = vec![true; candidates.len()];
    let mut compression = vec![None; candidates.len()];
    if options.compress {
        let estimates: Vec<_> = candidates.par_iter().map(compress::probe).collect();
        for (id, estimate) in estimates.into_iter().enumerate() {
            match estimate {
                Ok(estimate) => compression[id] = estimate,
                Err(error) => {
                    plan.issues.push((id, error));
                    available[id] = false;
                }
            }
        }
    }
    if options.dedupe {
        let (clusters, issues) = dedupe::clusters(candidates);
        for (id, error) in issues {
            available[id] = false;
            plan.issues.push((id, error));
        }
        for mut members in clusters {
            members.retain(|id| available[*id]);
            if members.len() < 2 {
                continue;
            }
            let existing = *members
                .iter()
                .min_by_key(|&&id| (allocated(&candidates[id]), id))
                .unwrap();
            let estimated = allocated(&candidates[existing]);
            let best_compression = members
                .iter()
                .filter_map(|&id| compression[id].map(|bytes| (bytes, id)))
                .min();
            let (canonical, estimated, compress) = match best_compression {
                Some((bytes, id)) if bytes < estimated => (id, bytes, true),
                _ => (existing, estimated, false),
            };
            let baseline = members.iter().map(|&id| allocated(&candidates[id])).sum();
            if estimated >= baseline {
                continue;
            }
            for &id in &members {
                available[id] = false;
            }
            plan.groups.push(Group {
                strategy: Strategy::Exact {
                    canonical,
                    members,
                    compress,
                },
                baseline,
                estimated,
            });
        }
    }
    if options.near_dup {
        let (suggestions, issues) =
            neardup::suggestions(candidates, &available, options.near_dup_min_size);
        plan.issues.extend(issues);
        select_near(
            &mut plan,
            candidates,
            suggestions,
            &compression,
            &mut available,
        );
    }
    if options.compress {
        for (target, estimated) in compression
            .into_iter()
            .enumerate()
            .filter(|(id, _)| available[*id])
        {
            if let Some(estimated) = estimated {
                plan.groups.push(Group {
                    strategy: Strategy::Compression { target },
                    baseline: allocated(&candidates[target]),
                    estimated,
                });
            } else if !candidates[target].stat.is_compressed {
                plan.incompressible.push(target);
            }
        }
    }
    plan
}

fn select_near(
    plan: &mut Plan,
    candidates: &[Candidate],
    suggestions: std::collections::BTreeMap<usize, Vec<neardup::Edit>>,
    compression: &[Option<u64>],
    available: &mut [bool],
) {
    let independent = |id: usize| compression[id].unwrap_or_else(|| allocated(&candidates[id]));
    let mut choices: Vec<_> = suggestions
        .into_iter()
        .filter_map(|(base, mut edits)| {
            edits.retain(|edit| edit.allocated_bytes < independent(edit.target));
            let near = allocated(&candidates[base])
                + edits.iter().map(|edit| edit.allocated_bytes).sum::<u64>();
            let other = independent(base)
                + edits
                    .iter()
                    .map(|edit| independent(edit.target))
                    .sum::<u64>();
            (near < other).then_some((other.saturating_sub(near), base, edits))
        })
        .collect();
    choices.sort_unstable_by_key(|(margin, base, _)| (std::cmp::Reverse(*margin), *base));
    for (_, base, mut edits) in choices {
        if !available[base] {
            continue;
        }
        edits.retain(|edit| available[edit.target]);
        if edits.is_empty() {
            continue;
        }
        let base_bytes = allocated(&candidates[base]);
        let estimated = base_bytes + edits.iter().map(|edit| edit.allocated_bytes).sum::<u64>();
        let independent_bytes = independent(base)
            + edits
                .iter()
                .map(|edit| independent(edit.target))
                .sum::<u64>();
        if estimated >= independent_bytes {
            continue;
        }
        let baseline = base_bytes
            + edits
                .iter()
                .map(|edit| allocated(&candidates[edit.target]))
                .sum::<u64>();
        available[base] = false;
        for edit in &edits {
            available[edit.target] = false;
        }
        plan.groups.push(Group {
            strategy: Strategy::Near { base, edits },
            baseline,
            estimated,
        });
    }
}

fn allocated(candidate: &Candidate) -> u64 {
    let Some(allocation) = candidate.stat.allocation else {
        return 0;
    };
    if candidate.stat.is_compressed {
        // APFS private size excludes the decmpfs resource fork on this host.
        return allocation
            .data_allocated
            .unwrap_or(candidate.stat.blocks.saturating_mul(512));
    }
    allocation.private_size
}

fn ensure_current(candidate: &Candidate) -> io::Result<()> {
    let current = apfs::stat(&candidate.path)?;
    if !current.same_version(&candidate.stat)
        || apfs::safety::file_type(current) != u32::from(libc::S_IFREG)
        || current.is_dataless
        || current.is_immutable
        || current.nlink != 1
    {
        return Err(io::Error::from_raw_os_error(libc::ESTALE));
    }
    if apfs::safety::sqlite_active(&candidate.path)? {
        return Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            "SQLite WAL or shared-memory sidecar is present",
        ));
    }
    Ok(())
}
