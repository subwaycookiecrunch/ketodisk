use super::{compress, ensure_current, neardup, recovery::Transaction};
use crate::apfs::{self, OpenElsewhere, Stat};
use crate::scanner::Candidate;
use rayon::prelude::*;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{self, Read};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime};

#[derive(Debug)]
pub struct VerifiedStage {
    pub original: Stat,
    pub replacement: Stat,
    pub sha256: [u8; 32],
}

/// Preserve metadata and verify an owned stage via fresh POSIX reads.
/// The target stays in place. The result certifies the stage at the point of verification.
pub fn verify_stage(target: &Candidate, stage: &Path) -> io::Result<VerifiedStage> {
    apfs::init_io_policy()?;
    let named_stage = stage
        .file_name()
        .is_some_and(|name| name.as_bytes().starts_with(b".ketodisk.tmp."));
    if !named_stage || target.path.parent() != stage.parent() || target.path == stage {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "stage must be a ketodisk temporary file in the target directory",
        ));
    }
    ensure_current(target)?;
    if target.stat.mode & 0o222 == 0 || !apfs::file_writable(&target.path)? {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "read-only target",
        ));
    }
    let original_file = apfs::open_read(&target.path)?;
    verify_fd(&original_file, &target.stat)?;
    let stage_metadata = apfs::stat(stage)?;
    if stage_metadata.dev != target.stat.dev
        || stage_metadata.ino == target.stat.ino
        || stage_metadata.size != target.stat.size
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "stage identity or size mismatch",
        ));
    }
    let stage_file = apfs::open_read(stage)?;
    verify_fd(&stage_file, &stage_metadata)?;

    if stage_metadata.is_compressed && !target.stat.is_compressed {
        apfs::reject_compression_xattrs(&original_file)?;
    }
    apfs::copy_metadata(
        &original_file,
        &stage_file,
        stage_metadata.is_compressed || target.stat.is_compressed,
    )?;
    super::profile::STAGE_SYNC.measure(|| super::durability::sync(&stage_file))?;
    let replacement = apfs::stat_fd(&stage_file)?;
    let stage_digest = hash_path(stage, &replacement)?;
    let original_digest = hash_path(&target.path, &target.stat)?;
    if stage_digest != original_digest {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "stage SHA-256 differs from the original",
        ));
    }
    ensure_current(target)?;
    if !apfs::stat(stage)?.same_version(&replacement) {
        return Err(io::Error::from_raw_os_error(libc::ESTALE));
    }
    Ok(VerifiedStage {
        original: target.stat,
        replacement,
        sha256: stage_digest,
    })
}

fn verify_fd(file: &File, expected: &Stat) -> io::Result<()> {
    let actual = apfs::stat_fd(file)?;
    if actual.is_dataless
        || actual.is_immutable
        || actual.nlink != 1
        || !actual.same_version(expected)
    {
        return Err(io::Error::from_raw_os_error(libc::ESTALE));
    }
    Ok(())
}

pub(crate) fn hash_path(path: &Path, expected: &Stat) -> io::Result<[u8; 32]> {
    let mut file = apfs::open_read(path)?;
    let mut sha256 = Sha256::new();
    let mut buffer = vec![0u8; 256 * 1024];
    loop {
        verify_fd(&file, expected)?;
        match file.read(&mut buffer) {
            Ok(0) => break,
            Ok(count) => sha256.update(&buffer[..count]),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    verify_fd(&file, expected)?;
    Ok(sha256.finalize().into())
}

pub enum Transform<'a> {
    Compress,
    Clone(&'a Candidate),
    Near {
        base: &'a Candidate,
        edit: &'a neardup::Edit,
    },
}

pub enum Event<'a> {
    StageCreated(&'a Path),
    Swapped(&'a Path),
}

#[derive(Debug)]
pub enum ResultKind {
    Optimized {
        bytes_read: u64,
        private_before: u64,
        private_after: u64,
        reclaimed: u64,
    },
    OpenByAnotherProcess,
    ConcurrentWrite,
}

fn current_with_cooldown(target: &Candidate, min_age: Duration) -> io::Result<()> {
    ensure_current(target)?;
    let options = apfs::safety::Options {
        min_age,
        ..Default::default()
    };
    if let Some(reason) = apfs::safety::file_skip(target.stat, options, SystemTime::now()) {
        return Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            reason.to_string(),
        ));
    }
    Ok(())
}

fn time_ns(time: SystemTime) -> io::Result<i128> {
    time.duration_since(SystemTime::UNIX_EPOCH)
        .map(|duration| duration.as_nanos() as i128)
        .map_err(io::Error::other)
}

fn inode(a: Stat, b: Stat) -> bool {
    (a.dev, a.ino) == (b.dev, b.ino)
}

fn swap_version(before: Stat, after: Stat, start: i128, end: i128) -> bool {
    let ctime = i128::from(after.ctime.0) * 1_000_000_000 + i128::from(after.ctime.1);
    inode(before, after)
        && before.size == after.size
        && before.mtime == after.mtime
        && (before.ctime == after.ctime || (start..=end).contains(&ctime))
        && before.mode == after.mode
        && before.flags == after.flags
        && after.nlink == 1
}

pub(super) fn equal_metadata(a: &Path, b: &Path, a_stat: Stat, b_stat: Stat) -> io::Result<bool> {
    let left = apfs::open_read(a)?;
    let right = apfs::open_read(b)?;
    verify_fd(&left, &a_stat)?;
    verify_fd(&right, &b_stat)?;
    apfs::metadata_equal(&left, &right, a_stat.is_compressed || b_stat.is_compressed)
}

fn planned_reclaim(target: &Candidate, stage: &Path, transform: &Transform<'_>) -> io::Result<u64> {
    let after = apfs::stat(stage)?;
    let allocation = after
        .allocation
        .ok_or_else(|| io::Error::other("stage allocation unavailable"))?;
    let bytes = match transform {
        Transform::Compress => return compress::measured_gain(target, after),
        Transform::Near { .. } => allocation.private_size,
        Transform::Clone(base) => {
            let source = apfs::stat(&base.path)?
                .allocation
                .ok_or_else(|| io::Error::other("clone source allocation unavailable"))?;
            if source.clone_id != allocation.clone_id
                || (after.blocks > 0 && allocation.may_share_blocks != Some(true))
            {
                return Err(io::Error::other(
                    "kernel did not confirm shared clone blocks",
                ));
            }
            allocation.private_size
        }
    };
    let reclaimed = super::allocated(target).saturating_sub(bytes);
    if reclaimed == 0 {
        return Err(io::Error::other(
            "staged representation has no verified physical savings",
        ));
    }
    Ok(reclaimed)
}

pub fn replace(
    target: &Candidate,
    transform: Transform<'_>,
    min_age: Duration,
    event: impl FnMut(Event<'_>),
) -> io::Result<ResultKind> {
    replace_guarded(target, transform, min_age, event, None)
}

struct ExecutionGuards<'a> {
    open_files: super::open_files::OpenFiles,
    durability: super::durability::Durability,
    cancelled: &'a AtomicBool,
}

fn replace_guarded(
    target: &Candidate,
    transform: Transform<'_>,
    min_age: Duration,
    mut event: impl FnMut(Event<'_>),
    guards: Option<&ExecutionGuards<'_>>,
) -> io::Result<ResultKind> {
    let result = replace_inner(target, transform, min_age, &mut event, guards);
    match result {
        Err(error) if error.raw_os_error() == Some(libc::ESTALE) => {
            if super::profile::enabled() {
                eprintln!("Pre-swap ESTALE on {}", target.path.display());
            }
            Ok(ResultKind::ConcurrentWrite)
        }
        result => result,
    }
}

fn replace_inner(
    target: &Candidate,
    transform: Transform<'_>,
    min_age: Duration,
    event: &mut impl FnMut(Event<'_>),
    guards: Option<&ExecutionGuards<'_>>,
) -> io::Result<ResultKind> {
    apfs::init_io_policy()?;
    current_with_cooldown(target, min_age)?;
    if target.stat.mode & 0o222 == 0 || !apfs::file_writable(&target.path)? {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "read-only target",
        ));
    }
    let mut tx = Transaction::new(&target.path)?;
    match &transform {
        Transform::Compress => {
            tx.empty()?;
            tx.record(&target.path, target.stat)?;
            compress::prepare(target, &tx.path)?;
        }
        Transform::Clone(base) | Transform::Near { base, .. } => {
            if base.stat.dev != target.stat.dev {
                return Err(io::Error::from_raw_os_error(libc::EXDEV));
            }
            ensure_current(base)?;
            apfs::clone_to_new_stage(&base.path, &tx.path)?;
            tx.record(&target.path, target.stat)?;
            ensure_current(base)?;
            if let Transform::Near { edit, .. } = &transform {
                neardup::patch_stage(target, edit, &tx.path)?;
            }
        }
    }
    event(Event::StageCreated(&tx.path));
    let verified = verify_stage(target, &tx.path)?;
    let reclaimed = planned_reclaim(target, &tx.path, &transform)?;
    let original_file = apfs::open_read(&target.path)?;
    let verified_file = apfs::open_read(&tx.path)?;
    tx.before_swap(verified.sha256)?;
    let durability = guards.map(|guard| &guard.durability);
    if let Err(error) = tx.flush_volume(durability) {
        tx.swap_failed();
        return Err(error);
    }
    let open_status = match guards {
        Some(guard) => guard.open_files.check(&target.path, verified.original),
        None => super::profile::PROCESS_LOOKUP.measure(|| apfs::open_elsewhere(&target.path)),
    };
    match open_status {
        Ok(OpenElsewhere::OpenByAnotherProcess) => {
            tx.swap_failed();
            return Ok(ResultKind::OpenByAnotherProcess);
        }
        Err(error) => {
            tx.swap_failed();
            return Err(error);
        }
        Ok(_) => {}
    }
    let preflight = (|| {
        verify_fd(&original_file, &verified.original)?;
        verify_fd(&verified_file, &verified.replacement)?;
        if !apfs::stat(&tx.path)?.same_version(&verified.replacement) {
            return Err(io::Error::from_raw_os_error(libc::ESTALE));
        }
        current_with_cooldown(target, min_age)
    })();
    if let Err(error) = preflight {
        tx.swap_failed();
        return Err(error);
    }
    let started = time_ns(SystemTime::now())?;
    if let Err(error) = apfs::swap_checked(
        &tx.path,
        &target.path,
        verified.replacement,
        verified.original,
    ) {
        tx.swap_failed();
        return Err(error);
    }
    let ended = time_ns(SystemTime::now())?;
    let displaced = apfs::stat_fd(&original_file)?;
    let installed = apfs::stat_fd(&verified_file)?;
    event(Event::Swapped(&tx.path));

    // APFS updates ctime on both entries as part of a successful swap.
    // Accept that update only inside the syscall window, verify semantic
    // content and metadata, then recheck the exact version before unlink.
    let postflight = (|| -> io::Result<bool> {
        let old_swap = swap_version(verified.original, displaced, started, ended);
        let new_swap = swap_version(verified.replacement, installed, started, ended);
        let old_path = apfs::stat(&tx.path)?.same_version(&displaced);
        let new_path = apfs::stat(&target.path)?.same_version(&installed);
        if !(old_swap && new_swap && old_path && new_path) {
            if super::profile::enabled() {
                eprintln!("Swap validation old {old_swap}, installed {new_swap}, displaced path {old_path}, installed path {new_path}\noriginal {:?}\ndisplaced {displaced:?}\nstage {:?}\ninstalled {installed:?}", verified.original, verified.replacement);
            }
            return Ok(false);
        }
        let hash = hash_path(&tx.path, &displaced)? == verified.sha256;
        let metadata = equal_metadata(&tx.path, &target.path, displaced, installed)?;
        let versions = apfs::stat(&tx.path)?.same_version(&displaced)
            && apfs::stat(&target.path)?.same_version(&installed);
        if super::profile::enabled() && !(hash && metadata && versions) {
            eprintln!("Swap verification hash {hash}, metadata {metadata}, versions {versions}");
        }
        Ok(hash && metadata && versions)
    })();
    if !matches!(postflight, Ok(true)) {
        if super::profile::enabled() {
            eprintln!("Post-swap rollback on {}: {postflight:?}; expected original {:?}, displaced {:?}, stage {:?}, installed {:?}, swap window {started}..{ended}",
                target.path.display(), verified.original.ctime, displaced.ctime, verified.replacement.ctime, installed.ctime);
        }
        rollback(&mut tx, target, &verified, installed)?;
        return Ok(ResultKind::ConcurrentWrite);
    }
    if let Err(error) = tx.remove_stage(displaced) {
        if error.raw_os_error() == Some(libc::ESTALE) {
            rollback(&mut tx, target, &verified, installed)?;
            return Ok(ResultKind::ConcurrentWrite);
        }
        return Err(error);
    }
    tx.flush_volume(durability)?;
    let after = apfs::stat(&target.path)?;
    Ok(ResultKind::Optimized {
        bytes_read: target.stat.size,
        private_before: target.stat.allocation.map_or(0, |a| a.private_size),
        private_after: after.allocation.map_or(0, |a| a.private_size),
        reclaimed,
    })
}

fn rollback(
    tx: &mut Transaction,
    target: &Candidate,
    verified: &VerifiedStage,
    installed: Stat,
) -> io::Result<()> {
    let moving = apfs::stat(&target.path)?;
    if !inode(moving, verified.replacement) || !inode(apfs::stat(&tx.path)?, verified.original) {
        return Err(io::Error::other(format!(
            "rollback could not identify both inodes; retained {}",
            tx.path.display()
        )));
    }
    apfs::rename_swap(&tx.path, &target.path).map_err(|error| {
        io::Error::other(format!(
            "rollback failed; retained {} ({error})",
            tx.path.display()
        ))
    })?;
    let now_staged = apfs::stat(&tx.path)?;
    if moving.same_version(&installed)
        && inode(now_staged, installed)
        && now_staged.mtime == installed.mtime
        && hash_path(&tx.path, &now_staged)? == verified.sha256
    {
        tx.remove_stage(now_staged)?;
    }
    Ok(())
}

#[derive(Debug, Serialize)]
pub struct Entry {
    pub path: String,
    pub status: &'static str,
    pub reason: Option<String>,
    pub bytes_read: u64,
    pub physical_reclaimed: u64,
    pub private_before: u64,
    pub private_after: u64,
}

#[derive(Debug, Serialize)]
pub struct VolumeDelta {
    pub mount: String,
    pub free_before: Option<u64>,
    pub free_after: Option<u64>,
    pub free_delta: Option<i128>,
    pub local_snapshots: Option<Vec<String>>,
    pub snapshot_status_error: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct Report {
    pub files: Vec<Entry>,
    pub volumes: Vec<VolumeDelta>,
}

fn attempt(
    candidate: &Candidate,
    transform: Transform<'_>,
    min_age: Duration,
    progress: &(impl Fn(&Entry) + Sync),
    guards: &ExecutionGuards<'_>,
) -> Entry {
    if guards.cancelled.load(Ordering::Relaxed) {
        let entry = skipped(&candidate.path, "Cancelled".into());
        progress(&entry);
        return entry;
    }
    let mut entry = Entry {
        path: candidate.path.to_string_lossy().into_owned(),
        status: "skipped",
        reason: None,
        bytes_read: 0,
        physical_reclaimed: 0,
        private_before: 0,
        private_after: 0,
    };
    match replace_guarded(candidate, transform, min_age, |_| {}, Some(guards)) {
        Ok(ResultKind::Optimized {
            bytes_read,
            private_before,
            private_after,
            reclaimed,
        }) => {
            entry.status = "optimized";
            entry.bytes_read = bytes_read;
            entry.physical_reclaimed = reclaimed;
            entry.private_before = private_before;
            entry.private_after = private_after;
        }
        Ok(ResultKind::OpenByAnotherProcess) => entry.reason = Some("OpenByAnotherProcess".into()),
        Ok(ResultKind::ConcurrentWrite) => entry.reason = Some("ConcurrentWrite".into()),
        Err(error) => {
            if !matches!(
                error.kind(),
                io::ErrorKind::PermissionDenied | io::ErrorKind::WouldBlock
            ) {
                entry.status = "failed";
            }
            entry.reason = Some(error.to_string());
        }
    }
    progress(&entry);
    entry
}

pub fn execute(
    scan: &crate::scanner::Scan,
    plan: &super::Plan,
    min_age: Duration,
    jobs: usize,
    progress: impl Fn(&Entry) + Sync,
) -> io::Result<Report> {
    execute_with_cancel(scan, plan, min_age, jobs, &AtomicBool::new(false), progress)
}

pub(crate) fn execute_with_cancel(
    scan: &crate::scanner::Scan,
    plan: &super::Plan,
    min_age: Duration,
    jobs: usize,
    cancelled: &AtomicBool,
    progress: impl Fn(&Entry) + Sync,
) -> io::Result<Report> {
    let free: Vec<_> = scan
        .volumes
        .values()
        .map(|v| apfs::volume_free_bytes(&v.mount).ok())
        .collect();
    let files = execute_files(scan, plan, min_age, jobs, cancelled, progress)?;
    let volumes = scan
        .volumes
        .values()
        .zip(free)
        .map(|(v, free_before)| {
            use apfs::snapshots::Status;
            let free_after = apfs::volume_free_bytes(&v.mount).ok();
            let (local_snapshots, snapshot_status_error) = match &v.snapshots {
                Status::None => (Some(Vec::new()), None),
                Status::Present(names) => (Some(names.clone()), None),
                Status::Unknown(error) => (None, Some(error.clone())),
            };
            VolumeDelta {
                mount: v.mount.to_string_lossy().into_owned(),
                free_before,
                free_after,
                free_delta: free_before
                    .zip(free_after)
                    .map(|(before, after)| i128::from(after) - i128::from(before)),
                local_snapshots,
                snapshot_status_error,
            }
        })
        .collect();
    Ok(Report { files, volumes })
}

pub(crate) fn execute_files(
    scan: &crate::scanner::Scan,
    plan: &super::Plan,
    min_age: Duration,
    jobs: usize,
    cancelled: &AtomicBool,
    progress: impl Fn(&Entry) + Sync,
) -> io::Result<Vec<Entry>> {
    use super::Strategy;
    let candidates = &scan.candidates;
    let guards = ExecutionGuards {
        open_files: super::open_files::OpenFiles::new(),
        durability: Default::default(),
        cancelled,
    };
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(jobs)
        .build()
        .map_err(io::Error::other)?;
    let files: Vec<Vec<Entry>> = pool.install(|| {
        plan.groups
            .par_iter()
            .map(|group| match &group.strategy {
                Strategy::Compression { target } => vec![attempt(
                    &candidates[*target],
                    Transform::Compress,
                    min_age,
                    &progress,
                    &guards,
                )],
                Strategy::Near { base, edits } => edits
                    .par_iter()
                    .map(|edit| {
                        attempt(
                            &candidates[edit.target],
                            Transform::Near {
                                base: &candidates[*base],
                                edit,
                            },
                            min_age,
                            &progress,
                            &guards,
                        )
                    })
                    .collect(),
                Strategy::Exact {
                    canonical,
                    members,
                    compress,
                } => {
                    let original = &candidates[*canonical];
                    let mut entries = Vec::new();
                    let replacement = if *compress {
                        let entry =
                            attempt(original, Transform::Compress, min_age, &progress, &guards);
                        let source_stat = if entry.status == "optimized" {
                            apfs::stat(&original.path).ok()
                        } else {
                            None
                        };
                        entries.push(entry);
                        source_stat.map(|stat| Candidate {
                            path: original.path.clone(),
                            stat,
                        })
                    } else {
                        None
                    };
                    let source = if *compress {
                        replacement.as_ref()
                    } else {
                        Some(original)
                    };
                    let clones: Vec<_> = members
                        .par_iter()
                        .filter(|&&idx| idx != *canonical)
                        .map(|&idx| match source {
                            Some(source) => attempt(
                                &candidates[idx],
                                Transform::Clone(source),
                                min_age,
                                &progress,
                                &guards,
                            ),
                            None => {
                                let reason = if cancelled.load(Ordering::Relaxed) {
                                    "Cancelled"
                                } else {
                                    "canonical_compression_unavailable"
                                };
                                let entry = skipped(&candidates[idx].path, reason.into());
                                progress(&entry);
                                entry
                            }
                        })
                        .collect();
                    entries.extend(clones);
                    entries
                }
            })
            .collect()
    });
    let mut files: Vec<_> = files.into_iter().flatten().collect();
    files.extend(scan.skipped.iter().map(|item| {
        skipped(
            &item.path,
            item.detail.as_ref().map_or_else(
                || item.reason.to_string(),
                |detail| format!("{} ({detail})", item.reason),
            ),
        )
    }));
    files.extend(
        plan.incompressible
            .iter()
            .map(|&idx| skipped(&candidates[idx].path, "incompressible".into())),
    );
    files.extend(
        plan.issues
            .iter()
            .map(|(idx, error)| skipped(&candidates[*idx].path, error.to_string())),
    );
    Ok(files)
}

fn skipped(path: &Path, reason: String) -> Entry {
    Entry {
        path: path.to_string_lossy().into_owned(),
        status: "skipped",
        reason: Some(reason),
        bytes_read: 0,
        physical_reclaimed: 0,
        private_before: 0,
        private_after: 0,
    }
}
