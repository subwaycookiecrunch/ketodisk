use crate::apfs::{self, safety, snapshots};
use rayon::prelude::*;
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::SystemTime;

pub(crate) mod fingerprint;

pub use safety::{Options, SkipReason};

#[derive(Debug)]
pub struct Candidate {
    pub path: PathBuf,
    pub stat: apfs::Stat,
}

#[derive(Debug)]
pub struct Skipped {
    pub path: PathBuf,
    pub reason: SkipReason,
    pub detail: Option<String>,
}

#[derive(Debug)]
pub struct Volume {
    pub mount: PathBuf,
    pub snapshots: snapshots::Status,
}

#[derive(Debug, Default)]
pub struct Scan {
    pub candidates: Vec<Candidate>,
    pub skipped: Vec<Skipped>,
    pub volumes: BTreeMap<u64, Volume>,
}

pub fn checked_path(path: &Path) -> io::Result<PathBuf> {
    let path = std::path::absolute(path)?;
    if path
        .components()
        .any(|component| component == std::path::Component::ParentDir)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "parent path components are unsupported",
        ));
    }
    Ok(path.components().collect())
}

fn ancestor_skip(path: &Path) -> io::Result<Option<SkipReason>> {
    let mut parents: Vec<_> = path.ancestors().skip(1).collect();
    parents.reverse();
    for parent in parents {
        let stat = apfs::stat(parent)?;
        if let Some(reason) = safety::node_skip(stat) {
            return Ok(Some(reason));
        }
        if safety::file_type(stat) != u32::from(libc::S_IFDIR) {
            return Ok(Some(SkipReason::UnsupportedFileType));
        }
    }
    Ok(None)
}

pub fn inspect(path: &Path) -> io::Result<(PathBuf, apfs::Stat, PathBuf)> {
    apfs::init_io_policy()?;
    let path = checked_path(path)?;
    if let Some(reason) = ancestor_skip(&path)? {
        return Err(io::Error::other(format!("excluded ancestor ({reason})")));
    }
    let stat = apfs::stat(&path)?;
    match safety::node_skip(stat) {
        None | Some(SkipReason::Dataless) => {}
        Some(reason) => return Err(io::Error::other(reason.to_string())),
    }
    let mount = apfs::volume_mount_point(&path)?;
    Ok((path, stat, mount))
}

pub fn scan(paths: &[PathBuf], options: Options) -> io::Result<Scan> {
    scan_with_cancel(paths, options, &AtomicBool::new(false))
}

pub(crate) fn scan_with_cancel(
    paths: &[PathBuf],
    options: Options,
    cancelled: &AtomicBool,
) -> io::Result<Scan> {
    apfs::init_io_policy()?;
    let now = SystemTime::now();
    let result = Mutex::new(Scan::default());
    let mut devices = BTreeMap::new();

    for input in paths {
        if cancelled.load(Ordering::Relaxed) {
            return Err(io::ErrorKind::Interrupted.into());
        }
        let root = match checked_path(input) {
            Ok(root) => root,
            Err(error) => {
                skip_io(&result, input.clone(), error);
                continue;
            }
        };
        let explicit_volume = safety::is_volume_path(&root);
        if let Some(reason) = safety::lexical_skip(&root, options, explicit_volume) {
            skip(&result, root, reason, None);
            continue;
        }
        match ancestor_skip(&root) {
            Ok(None) => {}
            Ok(Some(reason)) => {
                skip(&result, root, reason, Some("excluded ancestor".into()));
                continue;
            }
            Err(error) => {
                skip_io(&result, root, error);
                continue;
            }
        }
        let stat = match apfs::stat(&root) {
            Ok(stat) => stat,
            Err(error) => {
                skip_io(&result, root, error);
                continue;
            }
        };
        if let Some(reason) = safety::node_skip(stat) {
            skip(&result, root, reason, None);
            continue;
        }
        let mount = match apfs::volume_mount_point(&root) {
            Ok(mount) => mount,
            Err(error) if error.raw_os_error() == Some(libc::ENOTSUP) => {
                skip(&result, root, SkipReason::NonApfs, None);
                continue;
            }
            Err(error) => {
                skip_io(&result, root, error);
                continue;
            }
        };
        devices.entry(stat.dev).or_insert(mount);
        let walk = Walk {
            device: stat.dev,
            explicit_volume,
            options,
            now,
            result: &result,
            cancelled,
        };
        walk.visit(root, stat);
    }

    if cancelled.load(Ordering::Relaxed) {
        return Err(io::ErrorKind::Interrupted.into());
    }
    let mut result = result.into_inner().unwrap();
    result.volumes = devices
        .into_iter()
        .map(|(dev, mount)| {
            let snapshots = snapshots::local_time_machine_snapshots(&mount);
            (dev, Volume { mount, snapshots })
        })
        .collect();
    result
        .candidates
        .sort_unstable_by(|a, b| a.path.cmp(&b.path));
    result.candidates.dedup_by(|a, b| a.path == b.path);
    let eligible: BTreeSet<_> = result.candidates.iter().map(|entry| &entry.path).collect();
    result
        .skipped
        .retain(|entry| !eligible.contains(&entry.path));
    result
        .skipped
        .sort_unstable_by(|a, b| (&a.path, a.reason).cmp(&(&b.path, b.reason)));
    result
        .skipped
        .dedup_by(|a, b| a.path == b.path && a.reason == b.reason);
    Ok(result)
}

// The benchmark scans only the files it just created in its private fixture.
// This permits the system temporary directory without relaxing user scans.
pub(crate) fn scan_fixture(
    root: &Path,
    paths: &[PathBuf],
    cancelled: &AtomicBool,
) -> io::Result<Scan> {
    let (root, root_stat, mount) = inspect(root)?;
    let result = Mutex::new(Scan::default());
    let walk = Walk {
        device: root_stat.dev,
        explicit_volume: false,
        options: Options {
            min_age: std::time::Duration::ZERO,
            ..Options::default()
        },
        now: SystemTime::now(),
        result: &result,
        cancelled,
    };
    paths.par_iter().try_for_each(|path| {
        if cancelled.load(Ordering::Relaxed) {
            return Err(io::ErrorKind::Interrupted.into());
        }
        if !path.starts_with(&root) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "fixture path outside its root",
            ));
        }
        let stat = apfs::stat(path)?;
        if safety::file_type(stat) != u32::from(libc::S_IFREG) {
            return Err(io::Error::other(
                "fixture input is no longer a regular file",
            ));
        }
        walk.visit(path.clone(), stat);
        Ok(())
    })?;
    let mut scan = result.into_inner().unwrap();
    let snapshots = snapshots::local_time_machine_snapshots(&mount);
    scan.volumes
        .insert(root_stat.dev, Volume { mount, snapshots });
    scan.candidates.sort_unstable_by(|a, b| a.path.cmp(&b.path));
    Ok(scan)
}

fn skip(result: &Mutex<Scan>, path: PathBuf, reason: SkipReason, detail: Option<String>) {
    result.lock().unwrap().skipped.push(Skipped {
        path,
        reason,
        detail,
    });
}

fn skip_io(result: &Mutex<Scan>, path: PathBuf, error: io::Error) {
    let reason = SkipReason::from_io(&error);
    skip(result, path, reason, Some(error.to_string()));
}

struct Walk<'a> {
    device: u64,
    explicit_volume: bool,
    options: Options,
    now: SystemTime,
    result: &'a Mutex<Scan>,
    cancelled: &'a AtomicBool,
}

impl Walk<'_> {
    fn entry(&self, path: PathBuf) {
        if self.cancelled.load(Ordering::Relaxed) {
            return;
        }
        if let Some(reason) = safety::lexical_skip(&path, self.options, self.explicit_volume) {
            skip(self.result, path, reason, None);
            return;
        }
        match apfs::stat(&path) {
            Ok(stat) => self.visit(path, stat),
            Err(error) => skip_io(self.result, path, error),
        }
    }

    fn visit(&self, path: PathBuf, stat: apfs::Stat) {
        if let Some(reason) = safety::node_skip(stat) {
            skip(self.result, path, reason, None);
            return;
        }
        if stat.dev != self.device {
            skip(self.result, path, SkipReason::CrossVolume, None);
            return;
        }
        if safety::file_type(stat) == u32::from(libc::S_IFDIR) {
            match apfs::directory_names(&path) {
                Ok(names) => names
                    .into_par_iter()
                    .for_each(|name| self.entry(path.join(name))),
                Err(error) => skip_io(self.result, path, error),
            }
            return;
        }
        match self.file_skip(&path, stat) {
            Ok(None) => self
                .result
                .lock()
                .unwrap()
                .candidates
                .push(Candidate { path, stat }),
            Ok(Some(reason)) => skip(self.result, path, reason, None),
            Err(error) => skip_io(self.result, path, error),
        }
    }

    fn file_skip(&self, path: &Path, stat: apfs::Stat) -> io::Result<Option<SkipReason>> {
        if let Some(reason) = safety::file_skip(stat, self.options, self.now) {
            return Ok(Some(reason));
        }
        if safety::sqlite_active(path)? {
            return Ok(Some(SkipReason::SqliteActive));
        }
        let Some(allocation) = stat.allocation else {
            return Ok(Some(SkipReason::AllocationUnavailable));
        };
        match allocation.may_share_blocks {
            Some(true) => return Ok(Some(SkipReason::AlreadyCloned)),
            None => return Ok(Some(SkipReason::AllocationUnavailable)),
            Some(false) => {}
        }
        if allocation.clone_id != stat.ino {
            return Ok(Some(SkipReason::AlreadyCloned));
        }
        if !stat.is_compressed {
            let Some(data_allocated) = allocation.data_allocated else {
                return Ok(Some(SkipReason::AllocationUnavailable));
            };
            if allocation.private_size < data_allocated {
                return Ok(Some(SkipReason::AlreadyCloned));
            }
            if apfs::has_sparse_holes(path)? {
                return Ok(Some(SkipReason::Sparse));
            }
        }
        Ok(None)
    }
}
