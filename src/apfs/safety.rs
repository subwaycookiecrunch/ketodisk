use super::Stat;
use std::ffi::OsString;
use std::fmt;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path};
use std::time::{Duration, SystemTime};

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum SkipReason {
    AllocationUnavailable,
    AlreadyCloned,
    BelowMinimumSize,
    Bundle,
    CrossVolume,
    Dataless,
    Empty,
    HardLink,
    Hidden,
    Immutable,
    InvalidPath,
    MetadataError,
    MountNotExplicit,
    NonApfs,
    PermissionDenied,
    Recent,
    Sparse,
    SqliteActive,
    Symlink,
    SystemPath,
    Temporary,
    TimeMachine,
    UnsupportedFileType,
}

impl SkipReason {
    pub const fn code(self) -> &'static str {
        match self {
            Self::AllocationUnavailable => "allocation_unavailable",
            Self::AlreadyCloned => "already_cloned",
            Self::BelowMinimumSize => "below_minimum_size",
            Self::Bundle => "bundle",
            Self::CrossVolume => "cross_volume",
            Self::Dataless => "dataless",
            Self::Empty => "empty",
            Self::HardLink => "hard_link",
            Self::Hidden => "hidden",
            Self::Immutable => "immutable_or_append_only",
            Self::InvalidPath => "invalid_path",
            Self::MetadataError => "metadata_error",
            Self::MountNotExplicit => "mount_not_explicit",
            Self::NonApfs => "non_apfs",
            Self::PermissionDenied => "permission_denied",
            Self::Recent => "recent",
            Self::Sparse => "sparse",
            Self::SqliteActive => "sqlite_active",
            Self::Symlink => "symlink",
            Self::SystemPath => "system_path",
            Self::Temporary => "ketodisk_temporary",
            Self::TimeMachine => "time_machine",
            Self::UnsupportedFileType => "unsupported_file_type",
        }
    }

    pub fn from_io(error: &io::Error) -> Self {
        match error.kind() {
            io::ErrorKind::PermissionDenied => Self::PermissionDenied,
            io::ErrorKind::InvalidInput => Self::InvalidPath,
            _ => match error.raw_os_error() {
                Some(libc::ELOOP) => Self::Symlink,
                _ => Self::MetadataError,
            },
        }
    }
}

impl fmt::Display for SkipReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Options {
    pub min_age: Duration,
    pub min_size: u64,
    pub include_hidden: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            min_age: Duration::from_secs(300),
            min_size: 1,
            include_hidden: false,
        }
    }
}

pub(crate) fn lexical_skip(
    path: &Path,
    options: Options,
    explicit_volume: bool,
) -> Option<SkipReason> {
    if !path.is_absolute() || path.components().any(|part| part == Component::ParentDir) {
        return Some(SkipReason::InvalidPath);
    }
    let first = path
        .components()
        .nth(1)
        .map(|part| part.as_os_str().as_bytes());
    if first.is_some_and(|name| {
        [
            b"System".as_slice(),
            b"Library",
            b"Applications",
            b"usr",
            b"bin",
            b"sbin",
            b"private",
        ]
        .iter()
        .any(|excluded| name.eq_ignore_ascii_case(excluded))
    }) && !owned_temp_subtree(path)
    {
        return Some(SkipReason::SystemPath);
    }
    for component in path.components().filter_map(|part| match part {
        Component::Normal(name) => Some(name.as_bytes()),
        _ => None,
    }) {
        let name = component.to_ascii_lowercase();
        if name == b"backups.backupdb"
            || name == b".timemachine"
            || [b".backupbundle".as_slice(), b".backup", b".inprogress"]
                .iter()
                .any(|suffix| name.ends_with(suffix))
        {
            return Some(SkipReason::TimeMachine);
        }
        if [
            b".app".as_slice(),
            b".framework",
            b".bundle",
            b".kext",
            b".pkg",
        ]
        .iter()
        .any(|suffix| name.ends_with(suffix))
        {
            return Some(SkipReason::Bundle);
        }
        if name.starts_with(b".ketodisk.tmp.") {
            return Some(SkipReason::Temporary);
        }
        if !options.include_hidden && name.starts_with(b".") {
            return Some(SkipReason::Hidden);
        }
    }
    if is_volume_path(path) && !explicit_volume {
        return Some(SkipReason::MountNotExplicit);
    }
    None
}

// Permit a private, explicitly selected scratch directory without opening the
// system-wide temp directory or other protected paths under /private.
fn owned_temp_subtree(path: &Path) -> bool {
    let Ok(relative) = path.strip_prefix("/private/tmp") else {
        return false;
    };
    let Some(Component::Normal(directory)) = relative.components().next() else {
        return false;
    };
    // SAFETY: geteuid takes no arguments.
    let uid = unsafe { libc::geteuid() };
    super::stat(&Path::new("/private/tmp").join(directory)).is_ok_and(|stat| {
        file_type(stat) == u32::from(libc::S_IFDIR)
            && !stat.is_dataless
            && stat.uid == uid
            && stat.mode & 0o777 == 0o700
    })
}

pub(crate) fn is_volume_path(path: &Path) -> bool {
    let mut components = path.components().skip(1);
    components
        .next()
        .is_some_and(|part| part.as_os_str().as_bytes().eq_ignore_ascii_case(b"Volumes"))
        && components.next().is_some()
}

pub(crate) fn file_type(stat: Stat) -> u32 {
    stat.mode & u32::from(libc::S_IFMT)
}

pub(crate) fn node_skip(stat: Stat) -> Option<SkipReason> {
    if file_type(stat) == u32::from(libc::S_IFLNK) {
        return Some(SkipReason::Symlink);
    }
    if stat.is_dataless {
        return Some(SkipReason::Dataless);
    }
    if ![u32::from(libc::S_IFDIR), u32::from(libc::S_IFREG)].contains(&file_type(stat)) {
        return Some(SkipReason::UnsupportedFileType);
    }
    None
}

fn unix_ns(time: SystemTime) -> i128 {
    match time.duration_since(SystemTime::UNIX_EPOCH) {
        Ok(since_epoch) => since_epoch.as_nanos() as i128,
        Err(before_epoch) => -(before_epoch.duration().as_nanos() as i128),
    }
}

pub(crate) fn file_skip(stat: Stat, options: Options, now: SystemTime) -> Option<SkipReason> {
    if stat.nlink > 1 {
        return Some(SkipReason::HardLink);
    }
    if stat.is_immutable {
        return Some(SkipReason::Immutable);
    }
    if stat.size == 0 {
        return Some(SkipReason::Empty);
    }
    if stat.size < options.min_size {
        return Some(SkipReason::BelowMinimumSize);
    }
    let modified = i128::from(stat.mtime.0) * 1_000_000_000 + i128::from(stat.mtime.1);
    if unix_ns(now) - modified < options.min_age.as_nanos() as i128 {
        return Some(SkipReason::Recent);
    }
    None
}

pub(crate) fn sqlite_active(path: &Path) -> io::Result<bool> {
    let name = path.file_name().ok_or(io::ErrorKind::InvalidInput)?;
    for suffix in ["-wal", "-shm"] {
        if name.as_bytes().ends_with(suffix.as_bytes()) {
            return Ok(true);
        }
        let mut sidecar = OsString::from(name);
        sidecar.push(suffix);
        match path.with_file_name(sidecar).symlink_metadata() {
            Ok(_) => return Ok(true),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_paths_match_components() {
        let options = Options::default();
        assert_eq!(
            lexical_skip(Path::new("/System/file"), options, false),
            Some(SkipReason::SystemPath)
        );
        assert_eq!(
            lexical_skip(Path::new("/sYsTeM/file"), options, false),
            Some(SkipReason::SystemPath)
        );
        assert_eq!(
            lexical_skip(Path::new("/Systematic/file"), options, false),
            None
        );
        assert_eq!(
            lexical_skip(Path::new("/Users/../System/file"), options, false),
            Some(SkipReason::InvalidPath)
        );
    }

    #[test]
    fn temp_exceptions_require_an_owned_private_directory() {
        use std::fs;
        use std::os::unix::fs::PermissionsExt;

        let configured = std::env::var_os("KETODISK_TEST_ROOT");
        let root = configured
            .as_deref()
            .map_or(Path::new("/private/tmp"), Path::new);
        let dir = tempfile::Builder::new()
            .prefix("ketodisk-scope-")
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in(root)
            .unwrap();
        let temp = root
            .strip_prefix("/private/tmp")
            .ok()
            .and_then(|relative| relative.components().next())
            .map_or_else(
                || dir.path().to_owned(),
                |first| Path::new("/private/tmp").join(first),
            );
        assert_eq!(lexical_skip(dir.path(), Options::default(), false), None);
        assert_eq!(
            lexical_skip(Path::new("/private/tmp"), Options::default(), false),
            Some(SkipReason::SystemPath)
        );
        if temp == dir.path() {
            fs::set_permissions(&temp, fs::Permissions::from_mode(0o755)).unwrap();
            assert_eq!(
                lexical_skip(dir.path(), Options::default(), false),
                Some(SkipReason::SystemPath)
            );
        }
    }

    #[test]
    fn bundles_and_backups_are_excluded_recursively() {
        let options = Options {
            include_hidden: true,
            ..Options::default()
        };
        assert_eq!(
            lexical_skip(
                Path::new("/Users/test/Photo.APP/Contents/file"),
                options,
                false
            ),
            Some(SkipReason::Bundle)
        );
        assert_eq!(
            lexical_skip(Path::new("/Volumes/.timemachine/file"), options, true),
            Some(SkipReason::TimeMachine)
        );
    }

    #[test]
    fn volume_under_volumes_must_be_explicit() {
        let path = Path::new("/Volumes/Work/file");
        assert_eq!(
            lexical_skip(path, Options::default(), false),
            Some(SkipReason::MountNotExplicit)
        );
        assert_eq!(lexical_skip(path, Options::default(), true), None);
    }
}
