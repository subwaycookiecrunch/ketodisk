use std::ffi::{c_char, c_int, CStr, CString, OsString};
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};

pub mod safety;
pub mod snapshots;

#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
struct NativeStat {
    dev: u64,
    ino: u64,
    nlink: u64,
    size: u64,
    blocks: u64,
    private_size: u64,
    clone_id: u64,
    data_allocated: u64,
    mtime_sec: i64,
    mtime_nsec: i64,
    ctime_sec: i64,
    ctime_nsec: i64,
    birthtime_sec: i64,
    birthtime_nsec: i64,
    mode: u32,
    uid: u32,
    gid: u32,
    flags: u32,
    is_dataless: u32,
    is_compressed: u32,
    is_immutable: u32,
    has_allocation: u32,
    has_share_flag: u32,
    may_share_blocks: u32,
    has_data_allocated: u32,
}

extern "C" {
    fn apfs_disable_atime() -> c_int;
    fn apfs_prevent_materialization() -> c_int;
    fn apfs_is_apfs_volume(path: *const c_char) -> c_int;
    fn apfs_volume_free_bytes(path: *const c_char, out: *mut u64) -> c_int;
    fn apfs_volume_mount_point(path: *const c_char, out: *mut c_char, capacity: usize) -> c_int;
    fn apfs_directory_access(path: *const c_char, write_access: c_int) -> c_int;
    fn apfs_file_writable(path: *const c_char) -> c_int;
    fn apfs_stat_ext(path: *const c_char, out: *mut NativeStat) -> c_int;
    fn apfs_stat_fd(fd: c_int, out: *mut NativeStat) -> c_int;
    fn apfs_open_read(path: *const c_char) -> c_int;
    fn apfs_open_write_stage(path: *const c_char) -> c_int;
    fn apfs_open_directory(path: *const c_char) -> c_int;
    fn apfs_has_sparse_holes(fd: c_int) -> c_int;
    fn apfs_clonefile(source: *const c_char, stage: *const c_char) -> c_int;
    fn apfs_rename_swap(stage: *const c_char, target: *const c_char) -> c_int;
    fn apfs_rename_swap_checked(
        stage: *const c_char,
        target: *const c_char,
        replacement: *const NativeStat,
        original: *const NativeStat,
    ) -> c_int;
    fn apfs_unlink_checked(path: *const c_char, expected: *const NativeStat) -> c_int;
    fn apfs_open_elsewhere(path: *const c_char) -> c_int;
    fn apfs_open_vnodes(
        shard: u32,
        shards: u32,
        record: extern "C" fn(*mut std::ffi::c_void, u64, u64),
        context: *mut std::ffi::c_void,
    ) -> c_int;
    fn apfs_file_extents(
        fd: c_int,
        record: extern "C" fn(*mut std::ffi::c_void, u64, u64),
        context: *mut std::ffi::c_void,
    ) -> c_int;
    fn apfs_decmpfs_xattr_size(fd: c_int, size: *mut u64) -> c_int;
    fn apfs_copy_metadata(source: c_int, stage: c_int, skip_compression_xattrs: c_int) -> c_int;
    fn apfs_metadata_equal(source: c_int, stage: c_int, skip_compression_xattrs: c_int) -> c_int;
    fn apfs_reject_compression_xattrs(fd: c_int) -> c_int;
    fn apfs_compress_lzfse_decmpfs(source: *const c_char, stage: *const c_char) -> c_int;
    fn apfs_prepare_lzfse_decmpfs(source: *const c_char, stage: *const c_char) -> c_int;
    fn apfs_lzfse_block_size(input: *const u8, length: usize, result: *mut usize) -> c_int;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Allocation {
    pub private_size: u64,
    pub clone_id: u64,
    pub may_share_blocks: Option<bool>,
    pub data_allocated: Option<u64>,
}

#[derive(Clone, Copy, Debug)]
pub struct Stat {
    pub dev: u64,
    pub ino: u64,
    pub nlink: u64,
    pub size: u64,
    pub blocks: u64,
    pub allocation: Option<Allocation>,
    pub mtime: (i64, i64),
    pub ctime: (i64, i64),
    pub birthtime: (i64, i64),
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub flags: u32,
    pub is_dataless: bool,
    pub is_compressed: bool,
    pub is_immutable: bool,
}

impl Stat {
    pub fn same_version(&self, other: &Self) -> bool {
        (self.dev, self.ino, self.size, self.mtime, self.ctime)
            == (other.dev, other.ino, other.size, other.mtime, other.ctime)
    }
}

fn path_arg(path: &Path) -> io::Result<CString> {
    CString::new(path.as_os_str().as_bytes()).map_err(io::Error::other)
}

fn syscall(value: c_int) -> io::Result<c_int> {
    if value < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(value)
    }
}

/// Set the process policies before accessing candidate files.
pub fn init_io_policy() -> io::Result<()> {
    // SAFETY: These functions take no pointers and operate on this process.
    syscall(unsafe { apfs_disable_atime() })?;
    syscall(unsafe { apfs_prevent_materialization() })?;
    Ok(())
}

pub fn is_apfs(path: &Path) -> io::Result<bool> {
    let path = path_arg(path)?;
    // SAFETY: The NUL-terminated path lives through the call.
    Ok(syscall(unsafe { apfs_is_apfs_volume(path.as_ptr()) })? != 0)
}

pub fn volume_free_bytes(path: &Path) -> io::Result<u64> {
    let path = path_arg(path)?;
    let mut bytes = 0;
    // SAFETY: The path and the writable out parameter live through the call.
    syscall(unsafe { apfs_volume_free_bytes(path.as_ptr(), &mut bytes) })?;
    Ok(bytes)
}

pub fn volume_mount_point(path: &Path) -> io::Result<PathBuf> {
    let path = path_arg(path)?;
    let mut mount = [0u8; libc::MAXPATHLEN as usize];
    // SAFETY: The input and output buffers live through the call.
    syscall(unsafe {
        apfs_volume_mount_point(path.as_ptr(), mount.as_mut_ptr().cast(), mount.len())
    })?;
    let name = CStr::from_bytes_until_nul(&mount).map_err(io::Error::other)?;
    Ok(PathBuf::from(OsString::from_vec(name.to_bytes().to_vec())))
}

pub fn directory_access(path: &Path, write_access: bool) -> io::Result<bool> {
    let path = path_arg(path)?;
    // SAFETY: The NUL-terminated path lives through the call.
    Ok(syscall(unsafe { apfs_directory_access(path.as_ptr(), c_int::from(write_access)) })? != 0)
}

pub(crate) fn file_writable(path: &Path) -> io::Result<bool> {
    let path = path_arg(path)?;
    // SAFETY: The NUL-terminated path lives through the call.
    Ok(syscall(unsafe { apfs_file_writable(path.as_ptr()) })? != 0)
}

pub fn stat(path: &Path) -> io::Result<Stat> {
    let path = path_arg(path)?;
    let mut stat = NativeStat::default();
    // SAFETY: The path and writable C-layout result live through the call.
    syscall(unsafe { apfs_stat_ext(path.as_ptr(), &mut stat) })?;
    Ok(convert_stat(stat))
}

pub fn stat_fd(file: &File) -> io::Result<Stat> {
    let mut stat = NativeStat::default();
    // SAFETY: The descriptor and writable C-layout result live through the call.
    syscall(unsafe { apfs_stat_fd(file.as_raw_fd(), &mut stat) })?;
    Ok(convert_stat(stat))
}

fn convert_stat(stat: NativeStat) -> Stat {
    Stat {
        dev: stat.dev,
        ino: stat.ino,
        nlink: stat.nlink,
        size: stat.size,
        blocks: stat.blocks,
        allocation: (stat.has_allocation != 0).then_some(Allocation {
            private_size: stat.private_size,
            clone_id: stat.clone_id,
            may_share_blocks: (stat.has_share_flag != 0).then_some(stat.may_share_blocks != 0),
            data_allocated: (stat.has_data_allocated != 0).then_some(stat.data_allocated),
        }),
        mtime: (stat.mtime_sec, stat.mtime_nsec),
        ctime: (stat.ctime_sec, stat.ctime_nsec),
        birthtime: (stat.birthtime_sec, stat.birthtime_nsec),
        mode: stat.mode,
        uid: stat.uid,
        gid: stat.gid,
        flags: stat.flags,
        is_dataless: stat.is_dataless != 0,
        is_compressed: stat.is_compressed != 0,
        is_immutable: stat.is_immutable != 0,
    }
}

/// Open a regular, materialized file without following symlinks.
pub fn open_read(path: &Path) -> io::Result<File> {
    let path = path_arg(path)?;
    // SAFETY: The path lives through the call. A successful open transfers a new fd.
    let fd = syscall(unsafe { apfs_open_read(path.as_ptr()) })?;
    // SAFETY: The successful return transferred ownership of this fd.
    Ok(unsafe { File::from_raw_fd(fd) })
}

pub(crate) fn open_stage_write(path: &Path) -> io::Result<File> {
    let path = path_arg(path)?;
    // SAFETY: The path lives through the call. A successful open transfers a new fd.
    let fd = syscall(unsafe { apfs_open_write_stage(path.as_ptr()) })?;
    // SAFETY: The successful return transferred ownership of this fd.
    Ok(unsafe { File::from_raw_fd(fd) })
}

pub(crate) fn lzfse_block_size(input: &[u8]) -> io::Result<usize> {
    let mut size = 0;
    // SAFETY: The input and writable size out parameter live through the call.
    syscall(unsafe { apfs_lzfse_block_size(input.as_ptr(), input.len(), &mut size) })?;
    Ok(size)
}

pub fn has_sparse_holes(path: &Path) -> io::Result<bool> {
    let file = open_read(path)?;
    // SAFETY: The descriptor is open and exclusively owned by this function.
    Ok(syscall(unsafe { apfs_has_sparse_holes(file.as_raw_fd()) })? != 0)
}

struct Directory(*mut libc::DIR);

impl Drop for Directory {
    fn drop(&mut self) {
        // SAFETY: The guard owns the directory stream and closes it once.
        unsafe { libc::closedir(self.0) };
    }
}

fn open_directory(path: &Path) -> io::Result<File> {
    let path = path_arg(path)?;
    // SAFETY: The live path is NUL-terminated. A successful call returns a new fd.
    let fd = syscall(unsafe { apfs_open_directory(path.as_ptr()) })?;
    // SAFETY: A successful open transferred ownership of the descriptor.
    Ok(unsafe { File::from_raw_fd(fd) })
}

pub(crate) fn sync_directory(path: &Path) -> io::Result<()> {
    crate::engine::durability::sync(&open_directory(path)?)
}

pub(crate) fn directory_names(path: &Path) -> io::Result<Vec<OsString>> {
    let file = open_directory(path)?;
    // SAFETY: fdopendir consumes the valid descriptor only on success.
    let stream = unsafe { libc::fdopendir(file.as_raw_fd()) };
    if stream.is_null() {
        return Err(io::Error::last_os_error());
    }
    let _ = file.into_raw_fd();
    let directory = Directory(stream);
    let mut names = Vec::new();
    loop {
        // SAFETY: __error points to this thread's errno. Only this function uses
        // the live stream and copies the name before making another readdir call.
        let entry = unsafe {
            *libc::__error() = 0;
            libc::readdir(directory.0)
        };
        if entry.is_null() {
            let error = io::Error::last_os_error();
            if error.raw_os_error().is_some_and(|code| code != 0) {
                return Err(error);
            }
            break;
        }
        // SAFETY: readdir returned a dirent with a NUL-terminated name.
        let name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) }.to_bytes();
        if name != b"." && name != b".." {
            names.push(OsString::from_vec(name.to_vec()));
        }
    }
    Ok(names)
}

pub fn clone_to_new_stage(source: &Path, stage: &Path) -> io::Result<()> {
    let source = path_arg(source)?;
    let stage = path_arg(stage)?;
    // SAFETY: Both NUL-terminated paths live through the call.
    syscall(unsafe { apfs_clonefile(source.as_ptr(), stage.as_ptr()) })?;
    Ok(())
}

/// Swap directory entries. The caller must first verify content and identity.
/// The installed file takes the stage's inode number and gets a new ctime.
pub fn rename_swap(stage: &Path, target: &Path) -> io::Result<()> {
    let stage = path_arg(stage)?;
    let target = path_arg(target)?;
    // SAFETY: Both NUL-terminated paths live through the call.
    syscall(unsafe { apfs_rename_swap(stage.as_ptr(), target.as_ptr()) })?;
    Ok(())
}

fn native_version(stat: Stat) -> NativeStat {
    NativeStat {
        dev: stat.dev,
        ino: stat.ino,
        size: stat.size,
        mtime_sec: stat.mtime.0,
        mtime_nsec: stat.mtime.1,
        ctime_sec: stat.ctime.0,
        ctime_nsec: stat.ctime.1,
        ..Default::default()
    }
}

pub(crate) fn swap_checked(
    stage: &Path,
    target: &Path,
    replacement: Stat,
    original: Stat,
) -> io::Result<()> {
    let stage = path_arg(stage)?;
    let target = path_arg(target)?;
    // SAFETY: The paths and C-layout version arguments live through the call.
    syscall(unsafe {
        apfs_rename_swap_checked(
            stage.as_ptr(),
            target.as_ptr(),
            &native_version(replacement),
            &native_version(original),
        )
    })?;
    Ok(())
}

pub(crate) fn unlink_checked(path: &Path, stat: Stat) -> io::Result<()> {
    let path = path_arg(path)?;
    // SAFETY: The path and C-layout version argument live through the call.
    syscall(unsafe { apfs_unlink_checked(path.as_ptr(), &native_version(stat)) })?;
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenElsewhere {
    Clear,
    OpenByAnotherProcess,
    Restricted,
}

pub fn open_elsewhere(path: &Path) -> io::Result<OpenElsewhere> {
    let path = path_arg(path)?;
    // SAFETY: The NUL-terminated path lives through the call.
    match syscall(unsafe { apfs_open_elsewhere(path.as_ptr()) })? {
        0 => Ok(OpenElsewhere::Clear),
        1 => Ok(OpenElsewhere::OpenByAnotherProcess),
        2 => Ok(OpenElsewhere::Restricted),
        _ => Err(io::Error::other("unexpected process-inspection result")),
    }
}

type Vnodes = std::collections::HashSet<(u64, u64)>;

pub(crate) fn file_extents(file: &File) -> io::Result<Vec<(u64, u64)>> {
    extern "C" fn record(context: *mut std::ffi::c_void, start: u64, end: u64) {
        // SAFETY: The synchronous caller supplies an exclusive Vec pointer.
        unsafe { &mut *context.cast::<Vec<(u64, u64)>>() }.push((start, end));
    }
    let mut ranges = Vec::new();
    // SAFETY: The callback, output buffer and descriptor live through the native call.
    syscall(unsafe {
        apfs_file_extents(
            file.as_raw_fd(),
            record,
            (&mut ranges as *mut Vec<_>).cast(),
        )
    })?;
    Ok(ranges)
}

/// Return the stored decmpfs extended attribute size, including its header.
pub fn decmpfs_xattr_size(file: &File) -> io::Result<u64> {
    let mut size = 0;
    // SAFETY: The descriptor and output buffer live through the call.
    syscall(unsafe { apfs_decmpfs_xattr_size(file.as_raw_fd(), &mut size) })?;
    Ok(size)
}

pub(crate) fn open_vnodes(shard: u32, shards: u32) -> io::Result<Option<Vnodes>> {
    extern "C" fn record(context: *mut std::ffi::c_void, dev: u64, ino: u64) {
        // SAFETY: The native call invokes this callback synchronously, with the
        // exclusive context pointer supplied below.
        unsafe { &mut *context.cast::<Vnodes>() }.insert((dev, ino));
    }
    let mut found = Vnodes::new();
    // SAFETY: The callback and set live through the synchronous native call.
    match syscall(unsafe {
        apfs_open_vnodes(shard, shards, record, (&mut found as *mut Vnodes).cast())
    })? {
        0 => Ok(Some(found)),
        2 => Ok(None),
        _ => Err(io::Error::other("unexpected vnode snapshot result")),
    }
}

pub fn copy_metadata(source: &File, stage: &File, skip_compression_xattrs: bool) -> io::Result<()> {
    // SAFETY: Both descriptors are borrowed for the duration of the call.
    syscall(unsafe {
        apfs_copy_metadata(
            source.as_raw_fd(),
            stage.as_raw_fd(),
            c_int::from(skip_compression_xattrs),
        )
    })?;
    Ok(())
}

pub(crate) fn reject_compression_xattrs(file: &File) -> io::Result<()> {
    // SAFETY: The file descriptor lives through the call.
    syscall(unsafe { apfs_reject_compression_xattrs(file.as_raw_fd()) })?;
    Ok(())
}

pub(crate) fn metadata_equal(source: &File, stage: &File, skip: bool) -> io::Result<bool> {
    // SAFETY: Both open file descriptors live through the call.
    Ok(syscall(unsafe {
        apfs_metadata_equal(source.as_raw_fd(), stage.as_raw_fd(), c_int::from(skip))
    })? != 0)
}

/// Compress into a caller-owned, empty stage. Discard the stage on failure.
/// Read the stage back through a fresh descriptor before installing it.
pub fn compress_to_empty_stage(source: &Path, stage: &Path) -> io::Result<()> {
    let source = path_arg(source)?;
    let stage = path_arg(stage)?;
    // SAFETY: Both NUL-terminated paths live through the call.
    syscall(unsafe { apfs_compress_lzfse_decmpfs(source.as_ptr(), stage.as_ptr()) })?;
    Ok(())
}

pub(crate) fn prepare_compression(source: &Path, stage: &Path) -> io::Result<()> {
    let source = path_arg(source)?;
    let stage = path_arg(stage)?;
    // SAFETY: Both NUL-terminated paths live through the call.
    syscall(unsafe { apfs_prepare_lzfse_decmpfs(source.as_ptr(), stage.as_ptr()) })?;
    Ok(())
}
