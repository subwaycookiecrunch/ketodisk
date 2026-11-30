use crate::apfs::{self, OpenElsewhere, Stat};
use serde::{Deserialize, Serialize};
use std::ffi::{OsStr, OsString};
use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, BufReader, Write};
use std::mem::size_of;
use std::os::fd::AsRawFd;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

const PREFIX: &str = ".ketodisk.tmp.";

#[derive(Clone, Copy, Serialize, Deserialize)]
struct Identity {
    dev: u64,
    ino: u64,
}

impl From<Stat> for Identity {
    fn from(stat: Stat) -> Self {
        Self {
            dev: stat.dev,
            ino: stat.ino,
        }
    }
}

impl Identity {
    fn matches(self, stat: Stat) -> bool {
        self.dev == stat.dev
            && self.ino == stat.ino
            && stat.nlink == 1
            && apfs::safety::file_type(stat) == u32::from(libc::S_IFREG)
            && !stat.is_dataless
            && !stat.is_immutable
    }
}

#[derive(Serialize, Deserialize)]
struct Intent {
    target: Vec<u8>,
    original: Identity,
    stage: Identity,
}

pub(super) struct Transaction {
    pub path: PathBuf,
    journal: PathBuf,
    file: File,
    identity: Option<Identity>,
    may_remove: bool,
    journal_identity: Identity,
}

impl Transaction {
    pub fn new(target: &Path) -> io::Result<Self> {
        let mut nonce = 0u128;
        // SAFETY: The buffer is writable for exactly the provided size.
        unsafe { libc::arc4random_buf((&mut nonce as *mut u128).cast(), size_of::<u128>()) };
        let name = format!("{PREFIX}{}.{nonce:032x}", std::process::id());
        let parent = target.parent().ok_or(io::ErrorKind::InvalidInput)?;
        let path = parent.join(&name);
        let journal = parent.join(format!("{name}.txn"));
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW_ANY)
            .open(&journal)?;
        lock(&file)?;
        let journal_identity = apfs::stat_fd(&file)?.into();
        Ok(Self {
            path,
            journal,
            file,
            identity: None,
            may_remove: true,
            journal_identity,
        })
    }

    pub fn empty(&mut self) -> io::Result<()> {
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW_ANY)
            .open(&self.path)?;
        self.identity = Some(apfs::stat_fd(&file)?.into());
        Ok(())
    }

    pub fn record(&mut self, target: &Path, original: Stat) -> io::Result<()> {
        let stage = apfs::stat(&self.path)?;
        let identity = *self.identity.get_or_insert(stage.into());
        if !identity.matches(stage) {
            return Err(io::Error::from_raw_os_error(libc::ESTALE));
        }
        self.write(&Intent {
            target: target
                .file_name()
                .ok_or(io::ErrorKind::InvalidInput)?
                .as_bytes()
                .to_vec(),
            original: original.into(),
            stage: identity,
        })?;
        super::profile::DIRECTORY_SYNC
            .measure(|| apfs::sync_directory(target.parent().ok_or(io::ErrorKind::InvalidInput)?))
    }

    pub fn before_swap(&mut self, sha: [u8; 32]) -> io::Result<()> {
        self.write(&sha)?;
        self.may_remove = false;
        Ok(())
    }

    pub fn flush_volume(
        &self,
        durability: Option<&super::durability::Durability>,
    ) -> io::Result<()> {
        if let Some(durability) = durability {
            durability.flush(self.journal_identity.dev, &self.file)
        } else {
            super::profile::FULL_BARRIER.measure(|| self.file.sync_all())
        }
    }

    pub fn remove_stage(&mut self, expected: Stat) -> io::Result<()> {
        let current = apfs::stat(&self.path)?;
        if !current.same_version(&expected) {
            return Err(io::Error::from_raw_os_error(libc::ESTALE));
        }
        apfs::unlink_checked(&self.path, expected)?;
        self.identity = None;
        self.may_remove = true;
        if let Some(parent) = self.path.parent() {
            super::profile::DIRECTORY_SYNC.measure(|| apfs::sync_directory(parent))?;
        }
        Ok(())
    }

    pub fn swap_failed(&mut self) {
        self.may_remove = true;
    }

    fn write(&mut self, record: &impl Serialize) -> io::Result<()> {
        serde_json::to_writer(&mut self.file, record)?;
        self.file.write_all(b"\n")?;
        super::profile::JOURNAL_SYNC.measure(|| super::durability::sync(&self.file))
    }
}

impl Drop for Transaction {
    fn drop(&mut self) {
        if !self.may_remove {
            return;
        }
        if let Some(identity) = self.identity {
            match remove_identity(&self.path, identity) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(_) => return,
            }
        }
        let _ = remove_identity(&self.journal, self.journal_identity);
    }
}

fn lock(file: &File) -> io::Result<()> {
    // SAFETY: The file descriptor is open during flock.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn remove_identity(path: &Path, identity: Identity) -> io::Result<()> {
    let stat = apfs::stat(path)?;
    if !identity.matches(stat) {
        return Err(io::Error::from_raw_os_error(libc::ESTALE));
    }
    apfs::unlink_checked(path, stat)
}

fn stage_name(name: &OsStr) -> Option<&str> {
    let stage = name.to_str()?.strip_suffix(".txn")?;
    let (pid, nonce) = stage.strip_prefix(PREFIX)?.split_once('.')?;
    pid.parse::<u32>().ok()?;
    (matches!(nonce.len(), 8 | 32) && nonce.bytes().all(|b| b.is_ascii_hexdigit())).then_some(stage)
}

fn recover_one(directory: &Path, name: &OsStr, stage_name: &str) -> io::Result<bool> {
    let journal = directory.join(name);
    let stage = directory.join(stage_name);
    let metadata = apfs::stat(&journal)?;
    // SAFETY: geteuid has no arguments or memory effects.
    if metadata.uid != unsafe { libc::geteuid() }
        || metadata.mode & 0o777 != 0o600
        || metadata.size > 8192
        || !Identity::from(metadata).matches(metadata)
    {
        return Err(io::Error::other(
            "journal ownership, mode, or size could not be verified",
        ));
    }
    let file = apfs::open_read(&journal)?;
    if !apfs::stat_fd(&file)?.same_version(&metadata) {
        return Err(io::Error::other("journal changed during recovery"));
    }
    lock(&file)?;
    let mut lines = BufReader::new(&file).lines();
    let Some(Ok(line)) = lines.next() else {
        return Err(io::Error::other("journal has no complete stage record"));
    };
    let intent: Intent = serde_json::from_str(&line)?;
    let target_name = OsString::from_vec(intent.target);
    let mut components = Path::new(&target_name).components();
    if !matches!(components.next(), Some(std::path::Component::Normal(_)))
        || components.next().is_some()
        || target_name.as_bytes().contains(&b'/')
        || target_name.as_bytes().starts_with(PREFIX.as_bytes())
    {
        return Err(io::Error::other("journal target is not a valid filename"));
    }
    let stage_stat = match apfs::stat(&stage) {
        Ok(stat) => stat,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            remove_identity(&journal, metadata.into())?;
            return Ok(false);
        }
        Err(error) => return Err(error),
    };
    let target = directory.join(target_name);
    let target_stat = apfs::stat(&target)?;
    let process_state = apfs::open_elsewhere(&stage)?;
    if process_state != OpenElsewhere::Clear {
        return Err(io::Error::other(format!(
            "process inspection: {process_state:?}"
        )));
    }
    let unswapped = intent.stage.matches(stage_stat) && intent.original.matches(target_stat);
    let swapped = intent.original.matches(stage_stat) && intent.stage.matches(target_stat);
    if !unswapped && !swapped {
        return Err(io::Error::other(
            "journal does not match the current file identities",
        ));
    }
    let sha = lines
        .next()
        .transpose()?
        .map(|line| serde_json::from_str::<[u8; 32]>(&line))
        .transpose()?;
    if let Some(sha) = sha {
        if super::apply::hash_path(&stage, &stage_stat)? != sha
            || (swapped
                && (!super::apply::equal_metadata(&stage, &target, stage_stat, target_stat)?
                    || super::apply::hash_path(&target, &target_stat)? != sha))
            || !apfs::stat(&stage)?.same_version(&stage_stat)
            || !apfs::stat(&target)?.same_version(&target_stat)
        {
            return Err(io::Error::other("content, metadata, or identity changed"));
        }
    } else if swapped {
        return Err(io::Error::other(
            "displaced inode has no durable verification record",
        ));
    }
    apfs::unlink_checked(&stage, stage_stat)?;
    remove_identity(&journal, metadata.into())?;
    apfs::sync_directory(directory)?;
    file.sync_all()?;
    Ok(true)
}

#[derive(Default, Debug)]
pub struct Cleanup {
    pub removed: usize,
    pub retained: Vec<(PathBuf, String)>,
}

pub fn clean_temps(root: &Path) -> io::Result<Cleanup> {
    clean_temps_in(root, &AtomicBool::new(false), false)
}

pub(crate) fn clean_temps_with_cancel(root: &Path, cancelled: &AtomicBool) -> io::Result<Cleanup> {
    clean_temps_in(root, cancelled, true)
}

fn clean_temps_in(root: &Path, cancelled: &AtomicBool, interactive: bool) -> io::Result<Cleanup> {
    let mut cleanup = Cleanup::default();
    visit_journals(
        root,
        cancelled,
        interactive,
        |directory, name, stage| match recover_one(directory, name, stage) {
            Ok(true) => cleanup.removed += 1,
            Ok(false) => {}
            Err(error) => cleanup
                .retained
                .push((directory.join(name), error.to_string())),
        },
    )?;
    Ok(cleanup)
}

pub(crate) fn count_temps(root: &Path, cancelled: &AtomicBool) -> io::Result<usize> {
    let mut count = 0;
    visit_journals(root, cancelled, true, |_, _, _| count += 1)?;
    Ok(count)
}

fn visit_journals(
    root: &Path,
    cancelled: &AtomicBool,
    interactive: bool,
    mut visit: impl FnMut(&Path, &OsStr, &str),
) -> io::Result<()> {
    let (root, stat, _) = crate::scanner::inspect(root)?;
    let explicit_volume = apfs::safety::is_volume_path(&root);
    let mut pending = vec![root];
    while let Some(directory) = pending.pop() {
        if cancelled.load(Ordering::Relaxed) {
            break;
        }
        let names = match apfs::directory_names(&directory) {
            Ok(names) => names,
            Err(error)
                if interactive
                    && matches!(
                        error.kind(),
                        io::ErrorKind::PermissionDenied | io::ErrorKind::NotFound
                    ) =>
            {
                continue
            }
            Err(error) => return Err(error),
        };
        for name in names {
            if cancelled.load(Ordering::Relaxed) {
                return Ok(());
            }
            let path = directory.join(&name);
            if let Some(stage) = stage_name(&name) {
                visit(&directory, &name, stage);
            } else if !name.as_bytes().starts_with(PREFIX.as_bytes())
                && (!interactive
                    || apfs::safety::lexical_skip(&path, Default::default(), explicit_volume)
                        .is_none())
                && matches!(
                    apfs::stat(&path),
                    Ok(child) if child.dev == stat.dev && !child.is_dataless
                        && apfs::safety::file_type(child) == u32::from(libc::S_IFDIR)
                )
            {
                pending.push(path);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_nonce_stage_requires_a_valid_journal() {
        apfs::init_io_policy().unwrap();
        let fixture = tempfile::tempdir().unwrap();
        let root = fixture.path().canonicalize().unwrap();
        let target = root.join("original");
        let stage = root.join(".ketodisk.tmp.99999.deadbeef");
        let journal = root.join(".ketodisk.tmp.99999.deadbeef.txn");
        std::fs::write(&target, b"original bytes").unwrap();
        std::fs::write(&stage, b"staged bytes").unwrap();
        assert_eq!(clean_temps(&root).unwrap().removed, 0);
        assert!(stage.exists());

        {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&journal)
                .unwrap();
            serde_json::to_writer(
                &mut file,
                &Intent {
                    target: b"original".to_vec(),
                    original: apfs::stat(&target).unwrap().into(),
                    stage: apfs::stat(&stage).unwrap().into(),
                },
            )
            .unwrap();
            file.sync_all().unwrap();
        }
        let cleaned = clean_temps(&root).unwrap();
        assert_eq!(cleaned.removed, 1, "{cleaned:?}");
        assert!(!stage.exists());
        assert!(!journal.exists());
        assert_eq!(std::fs::read(&target).unwrap(), b"original bytes");
    }
}
