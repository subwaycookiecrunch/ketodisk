#![cfg(target_os = "macos")]

use ketodisk::apfs::{self, Stat};
use sha2::{Digest, Sha256};
use std::ffi::CStr;
use std::fs::{self, File, FileTimes, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::{symlink, FileExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime};

const KIB: usize = 1024;
const MIB: usize = 1024 * KIB;
const PAGE: usize = 4 * KIB;

fn fixture() -> (tempfile::TempDir, PathBuf) {
    apfs::init_io_policy().expect("disable atime and dataless materialization");
    let dir = tempfile::Builder::new()
        .prefix("ketodisk-gate0.")
        .tempdir()
        .unwrap();
    let root = dir.path().canonicalize().unwrap();
    assert!(
        apfs::is_apfs(&root).unwrap(),
        "Gate 0 needs a real APFS directory"
    );
    (dir, root)
}

fn create(path: &Path, bytes: &[u8]) {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .unwrap();
    file.write_all(bytes).unwrap();
    file.sync_all().unwrap();
}

fn hash(path: &Path) -> [u8; 32] {
    let mut file = apfs::open_read(path).unwrap();
    let mut hash = Sha256::new();
    let mut buffer = vec![0; 64 * KIB];
    loop {
        let bytes = file.read(&mut buffer).unwrap();
        if bytes == 0 {
            return hash.finalize().into();
        }
        hash.update(&buffer[..bytes]);
    }
}

fn stat(path: &Path) -> Stat {
    let stat = apfs::stat(path).unwrap();
    assert!(
        stat.allocation.is_some(),
        "APFS attributes missing for {path:?}"
    );
    stat
}

fn read_xattr(fd: &File, attr: &CStr, options: libc::c_int) -> Vec<u8> {
    // SAFETY: fd is open and attr is a live C string. A null buffer queries length.
    let size = unsafe {
        libc::fgetxattr(
            fd.as_raw_fd(),
            attr.as_ptr(),
            std::ptr::null_mut(),
            0,
            0,
            options,
        )
    };
    assert!(
        size >= 0,
        "read {attr:?}: {}",
        std::io::Error::last_os_error()
    );
    let mut data = vec![0u8; size as usize];
    // SAFETY: The buffer is writable for the specified length.
    let actual = unsafe {
        libc::fgetxattr(
            fd.as_raw_fd(),
            attr.as_ptr(),
            data.as_mut_ptr().cast(),
            data.len(),
            0,
            options,
        )
    };
    assert_eq!(actual, size);
    data
}

fn assert_compression(source_bytes: &[u8], expected_type: u32) {
    let (_dir, root) = fixture();
    let source = root.join("source");
    let stage = root.join(".ketodisk.tmp.compression");
    create(&source, source_bytes);
    create(&stage, &[]);
    let before = stat(&source);
    let source_hash = hash(&source);

    apfs::compress_to_empty_stage(&source, &stage).unwrap();

    let after = stat(&stage);
    let original = before.allocation.unwrap().private_size;
    let compressed = after.allocation.unwrap().private_size;
    assert!(after.is_compressed);
    assert_eq!(after.size, before.size);
    assert_eq!(hash(&stage), source_hash);
    assert_eq!(hash(&source), source_hash);
    let fd = apfs::open_read(&stage).unwrap();
    let header = read_xattr(&fd, c"com.apple.decmpfs", libc::XATTR_SHOWCOMPRESSION);
    assert_eq!(&header[..4], b"fpmc");
    assert_eq!(
        u32::from_le_bytes(header[4..8].try_into().unwrap()),
        expected_type
    );
    assert!(compressed < original);
    assert!(after.blocks < before.blocks);
    eprintln!(
        "Type {expected_type}: private {original} → {compressed} bytes, st_blocks × 512 {} → {} bytes",
        before.blocks * 512,
        after.blocks * 512,
    );
}

#[test]
fn type_11_inline_reads_identically() {
    assert_compression(&vec![b'k'; 2 * KIB], 11);
}

#[test]
fn type_12_resource_fork_reads_identically() {
    assert_compression(&vec![b'c'; 5 * MIB], 12);
}

#[test]
fn type_12_handles_a_raw_block_and_short_tail() {
    let mut bytes = vec![b'c'; MIB + 137];
    let mut random = 0x41a9_782du32;
    for byte in &mut bytes[64 * KIB..128 * KIB] {
        random ^= random << 13;
        random ^= random >> 17;
        random ^= random << 5;
        *byte = random as u8;
    }
    assert_compression(&bytes, 12);
}

#[test]
fn exact_clone_uses_shared_blocks() {
    let (_dir, root) = fixture();
    let source = root.join("source");
    let stage = root.join(".ketodisk.tmp.clone");
    create(&source, &vec![0x24; MIB]);
    let before = stat(&source).allocation.unwrap();
    assert!(before.private_size > 0);

    apfs::clone_to_new_stage(&source, &stage).unwrap();

    let source_alloc = stat(&source).allocation.unwrap();
    let stage_alloc = stat(&stage).allocation.unwrap();
    assert_eq!(source_alloc.clone_id, stage_alloc.clone_id);
    assert_eq!(source_alloc.private_size, 0);
    assert_eq!(stage_alloc.private_size, 0);
    assert_eq!(hash(&source), hash(&stage));
    eprintln!(
        "Exact clone: private {} → 0 bytes per file; shared clone ID {}",
        before.private_size, stage_alloc.clone_id
    );
}

#[test]
fn near_clone_preserves_both_hashes_and_shares_fifteen_mib() {
    let (_dir, root) = fixture();
    let base = root.join("base");
    let target = root.join("target");
    let stage = root.join(".ketodisk.tmp.near-clone");
    let base_bytes = vec![0x28; 16 * MIB];
    let mut target_bytes = base_bytes.clone();
    let difference = 2 * MIB..3 * MIB;
    target_bytes[difference.clone()].fill(0x6a);
    create(&base, &base_bytes);
    create(&target, &target_bytes);
    let base_hash = hash(&base);
    let target_hash = hash(&target);
    assert_ne!(base_hash, target_hash);
    let before = stat(&base).allocation.unwrap().private_size
        + stat(&target).allocation.unwrap().private_size;
    assert_eq!(before, 32 * MIB as u64);

    apfs::clone_to_new_stage(&base, &stage).unwrap();
    let patch = OpenOptions::new().write(true).open(&stage).unwrap();
    for offset in difference.step_by(PAGE) {
        patch
            .write_all_at(&target_bytes[offset..offset + PAGE], offset as u64)
            .unwrap();
    }
    patch.sync_all().unwrap();
    drop(patch);
    assert_eq!(hash(&base), base_hash);
    assert_eq!(hash(&stage), target_hash);
    assert_eq!(hash(&target), target_hash);

    let base_after = stat(&base);
    let base_private = base_after.allocation.unwrap().private_size;
    let stage_private = stat(&stage).allocation.unwrap().private_size;
    let after = base_private + stage_private;
    eprintln!("Near clone: private {before} → {after} bytes (base={base_private}, patched clone={stage_private})");
    assert_eq!(base_private, MIB as u64);
    assert_eq!(stage_private, MIB as u64);

    // This fixture has just one clone relation. Count the base's allocated
    // bytes once and add the patched clone's exclusive bytes.
    let combined_with_shared_counted_once = base_after.blocks * 512 + stage_private;
    eprintln!("Near clone: allocated bytes counting shared blocks once in this fixture: {combined_with_shared_counted_once}");
    assert_eq!(combined_with_shared_counted_once, 17 * MIB as u64);
}

#[test]
fn metadata_preserves_owner_mode_times_xattrs_and_acl() {
    let (_dir, root) = fixture();
    let source = root.join("source");
    let stage = root.join(".ketodisk.tmp.metadata");
    create(&source, b"same bytes");
    create(&stage, b"same bytes");
    let source_fd = apfs::open_read(&source).unwrap();
    let stage_fd = apfs::open_read(&stage).unwrap();
    let permissions = fs::Permissions::from_mode(0o640);
    fs::set_permissions(&source, permissions).unwrap();
    let times = [
        libc::timespec {
            tv_sec: 1_700_000_123,
            tv_nsec: 111_222_333,
        },
        libc::timespec {
            tv_sec: 1_700_001_456,
            tv_nsec: 444_555_666,
        },
    ];
    // SAFETY: The file descriptor is live and futimens reads exactly two timestamps.
    assert_eq!(
        unsafe { libc::futimens(source_fd.as_raw_fd(), times.as_ptr()) },
        0
    );
    let custom = c"user.ketodisk.test";
    let finder = c"com.apple.FinderInfo";
    let finder_bytes = b"TEXTttxt\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0";
    let attributes: [(&CStr, &[u8]); 2] = [(custom, b"kept\0verbatim"), (finder, finder_bytes)];
    for (name, value) in attributes {
        // SAFETY: The file descriptor, name and input buffer live through fsetxattr.
        assert_eq!(
            unsafe {
                libc::fsetxattr(
                    source_fd.as_raw_fd(),
                    name.as_ptr(),
                    value.as_ptr().cast(),
                    value.len(),
                    0,
                    0,
                )
            },
            0,
            "{}",
            std::io::Error::last_os_error()
        );
    }
    let extra = c"user.ketodisk.stage-only";
    // SAFETY: The descriptor and buffers are valid for the duration of fsetxattr.
    assert_eq!(
        unsafe {
            libc::fsetxattr(
                stage_fd.as_raw_fd(),
                extra.as_ptr(),
                b"x".as_ptr().cast(),
                1,
                0,
                0,
            )
        },
        0
    );
    let chmod = Command::new("/bin/chmod")
        .args(["+a", "everyone allow read"])
        .arg(&source)
        .output()
        .unwrap();
    assert!(chmod.status.success(), "{:?}", chmod);
    let before = stat(&source);
    assert_ne!(before.birthtime, stat(&stage).birthtime);

    apfs::copy_metadata(&source_fd, &stage_fd, false).unwrap();

    let after = stat(&stage);
    assert_eq!(
        (before.uid, before.gid, before.mode),
        (after.uid, after.gid, after.mode)
    );
    assert_eq!(before.flags, after.flags);
    assert_eq!(before.mtime, after.mtime);
    assert_eq!(before.birthtime, after.birthtime);
    let metadata = stage_fd.metadata().unwrap();
    assert_eq!(
        (metadata.atime(), metadata.atime_nsec()),
        (times[0].tv_sec, times[0].tv_nsec)
    );
    for (name, value) in attributes {
        assert_eq!(read_xattr(&stage_fd, name, 0), value);
    }
    // SAFETY: The file descriptor and name are live. A null buffer queries length.
    assert_eq!(
        unsafe {
            libc::fgetxattr(
                stage_fd.as_raw_fd(),
                extra.as_ptr(),
                std::ptr::null_mut(),
                0,
                0,
                0,
            )
        },
        -1
    );
    assert_eq!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::ENOATTR)
    );
    let acl = |path: &Path| {
        let listing = Command::new("/bin/ls")
            .arg("-lde")
            .arg(path)
            .output()
            .unwrap();
        assert!(listing.status.success());
        String::from_utf8(listing.stdout)
            .unwrap()
            .lines()
            .skip(1)
            .map(str::trim)
            .collect::<Vec<_>>()
            .join("\n")
    };
    let original_acl = acl(&source);
    assert!(original_acl.contains("allow read"));
    assert_eq!(acl(&stage), original_acl);
}

#[test]
fn rename_swap_installs_the_verified_stage_inode() {
    let (_dir, root) = fixture();
    let target = root.join("target");
    let stage = root.join(".ketodisk.tmp.swap");
    create(&target, b"verify both inodes");
    create(&stage, b"verify both inodes");
    let target_before = stat(&target);
    let stage_before = stat(&stage);
    let expected = hash(&target);
    assert_eq!(hash(&stage), expected);

    apfs::rename_swap(&stage, &target).unwrap();

    assert_eq!(stat(&target).ino, stage_before.ino);
    assert_eq!(stat(&stage).ino, target_before.ino);
    assert_eq!(hash(&target), expected);
    assert_eq!(hash(&stage), expected);
}

#[test]
fn posix_reads_leave_atime_unchanged() {
    let (_dir, root) = fixture();
    let source = root.join("source");
    create(&source, b"read without updating access time");
    let file = apfs::open_read(&source).unwrap();
    let times = [
        libc::timespec {
            tv_sec: 1_700_000_000,
            tv_nsec: 123_456_789,
        },
        libc::timespec {
            tv_sec: 1_700_100_000,
            tv_nsec: 987_654_321,
        },
    ];
    // SAFETY: The descriptor is live and futimens reads two timestamps.
    assert_eq!(
        unsafe { libc::futimens(file.as_raw_fd(), times.as_ptr()) },
        0
    );
    let expected: [u8; 32] = Sha256::digest(b"read without updating access time").into();
    assert_eq!(hash(&source), expected);
    let metadata = file.metadata().unwrap();
    assert_eq!(
        (metadata.atime(), metadata.atime_nsec()),
        (times[0].tv_sec, times[0].tv_nsec)
    );
}

fn scanner_fixture() -> (tempfile::TempDir, PathBuf) {
    apfs::init_io_policy().unwrap();
    let parent = std::env::var_os("KETODISK_TEST_ROOT")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")));
    let dir = tempfile::Builder::new()
        .prefix("ketodisk-scan-")
        .tempdir_in(parent)
        .unwrap();
    let root = dir.path().canonicalize().unwrap();
    assert!(apfs::is_apfs(&root).unwrap());
    (dir, root)
}

fn make_old(path: &Path) {
    let stamp = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_123);
    OpenOptions::new()
        .write(true)
        .open(path)
        .unwrap()
        .set_times(FileTimes::new().set_modified(stamp))
        .unwrap();
}

#[test]
fn bare_command_with_piped_input_and_output_prints_help_without_waiting() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_ketodisk"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // Keep the input pipe open to distinguish printing help from waiting for EOF.
    let _input = child.stdin.take().unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while child.try_wait().unwrap().is_none() {
        if Instant::now() >= deadline {
            child.kill().unwrap();
            child.wait().unwrap();
            panic!("bare ketodisk waited for non-terminal input");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let output = child.wait_with_output().unwrap();
    let help = Command::new(env!("CARGO_BIN_EXE_ketodisk"))
        .arg("--help")
        .output()
        .unwrap();
    assert!(output.status.success());
    assert!(output.stderr.is_empty());
    assert!(help.status.success());
    assert_eq!(output.stdout, help.stdout);
    assert!(String::from_utf8_lossy(&output.stdout).contains("Usage: ketodisk"));
}

#[test]
fn quick_scan_menu_reports_progress_before_verified_results() {
    let (_dir, root) = scanner_fixture();
    let downloads = root.join("Downloads");
    fs::create_dir(&downloads).unwrap();
    let file = downloads.join("archive.txt");
    create(&file, &vec![b't'; MIB]);
    make_old(&file);
    let expected = hash(&file);

    let mut master = -1;
    let mut slave = -1;
    let mut size = libc::winsize {
        ws_row: 30,
        ws_col: 100,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    // SAFETY: openpty fills both descriptor outputs on success; default settings are requested.
    let status = unsafe {
        libc::openpty(
            &mut master,
            &mut slave,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut size,
        )
    };
    assert_eq!(status, 0, "{}", std::io::Error::last_os_error());
    // SAFETY: openpty transferred ownership of these two descriptors.
    let mut master = unsafe { File::from_raw_fd(master) };
    let slave = unsafe { File::from_raw_fd(slave) };
    // SAFETY: The descriptor belongs to this test and must stay out of the child.
    assert_eq!(
        unsafe { libc::fcntl(master.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) },
        0
    );
    let process = Command::new(env!("CARGO_BIN_EXE_ketodisk"))
        .current_dir(&root)
        .env("HOME", &root)
        .env("TERM", "xterm-256color")
        .env("NO_COLOR", "1")
        .stdin(slave.try_clone().unwrap())
        .stdout(slave.try_clone().unwrap())
        .stderr(slave)
        .spawn()
        .unwrap();
    struct Running(std::process::Child);
    impl Drop for Running {
        fn drop(&mut self) {
            if matches!(self.0.try_wait(), Ok(None)) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
    }
    let mut child = Running(process);
    let mut out = String::new();
    read_menu_until(&mut master, &mut out, "5. Quit");
    assert!(out.contains("Quick Scan"));
    assert!(out.contains(concat!("KETODISK v", env!("CARGO_PKG_VERSION"))));
    assert!(out.contains("Free up disk space without deleting files."));
    assert!(!out.contains("\x1b[1;38;5;204m"));
    master.write_all(b"\r").unwrap();
    read_menu_until(&mut master, &mut out, "Optimize files");
    assert!(out.contains("Scan preview"));
    assert!(out.contains("0 files will be deleted"));
    master.write_all(b"\r").unwrap();
    read_menu_until(&mut master, &mut out, "Skipped or stopped: 0");
    assert!(out.contains("0 files deleted"));
    assert!(
        out.find("Files checked: 0 / 1").unwrap() < out.find("Files checked: 1 / 1").unwrap(),
        "{out}"
    );
    assert!(
        out.find("Files checked: 1 / 1").unwrap() < out.find("Verified results").unwrap(),
        "{out}"
    );
    read_menu_until(&mut master, &mut out, "2. Quit");
    master.write_all(b"q").unwrap();
    read_menu_until(&mut master, &mut out, "Thanks for using ketodisk.");
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(status) = child.0.try_wait().unwrap() {
            assert!(status.success(), "{status}");
            break;
        }
        assert!(Instant::now() < deadline, "the menu did not exit");
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(hash(&file), expected);
}

fn read_menu_until(master: &mut File, out: &mut String, text: &str) {
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut buffer = [0; 4096];
    while !out.contains(text) {
        assert!(Instant::now() < deadline, "missing {text:?} in {out:?}");
        let mut fd = libc::pollfd {
            fd: master.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: poll borrows one live descriptor.
        let ready = unsafe { libc::poll(&mut fd, 1, 100) };
        if ready > 0 {
            let count = master.read(&mut buffer).unwrap();
            assert_ne!(count, 0, "PTY closed before {text:?}");
            out.push_str(&String::from_utf8_lossy(&buffer[..count]));
        }
    }
}

#[test]
fn scan_and_apply_json_keep_cli_options_and_report_shape() {
    let (_dir, root) = scanner_fixture();
    let file = root.join("archive.jsonl");
    create(&file, &vec![b'a'; MIB]);
    make_old(&file);
    let expected = hash(&file);
    let run = |args: &[&str]| {
        let output = Command::new(env!("CARGO_BIN_EXE_ketodisk"))
            .args(args)
            .arg(&root)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        assert!(output.stderr.is_empty());
        serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap()
    };
    let flags = [
        "--json",
        "--min-age",
        "0",
        "--min-size",
        "1KiB",
        "--no-dedupe",
        "--no-near-dup",
    ];
    let mut scan = vec!["scan"];
    scan.extend(flags);
    let preview = run(&scan);
    assert_eq!(preview["combined"]["files"], 1, "{preview}");
    assert_eq!(preview["groups"]["LZFSE"]["files"], 1);
    let mut dry = vec!["apply", "--dry-run"];
    dry.extend(flags);
    assert_eq!(run(&dry), preview);
    let mut apply = vec!["apply", "--yes", "--verify", "--jobs", "1"];
    apply.extend(flags);
    let output = run(&apply);
    assert_eq!(output["preview"], preview);
    let files = output["report"]["files"].as_array().unwrap();
    assert_eq!(files.len(), 1);
    assert_eq!(files[0]["status"], "optimized");
    assert!(files[0]["physical_reclaimed"].as_u64().unwrap() > 0);
    assert_eq!(hash(&file), expected);
    assert!(apfs::stat(&file).unwrap().is_compressed);
}

struct ClearImmutable(PathBuf);

impl Drop for ClearImmutable {
    fn drop(&mut self) {
        let _ = Command::new("/usr/bin/chflags")
            .arg("nouchg")
            .arg(&self.0)
            .status();
    }
}

#[test]
fn scanner_reports_exclusions_without_descending_into_bundles() {
    use ketodisk::scanner::{scan, Options, SkipReason};

    let (_dir, root) = scanner_fixture();
    let kept = root.join("old.txt");
    let link = root.join("link.txt");
    let hardlink_a = root.join("hard-a");
    let hardlink_b = root.join("hard-b");
    let bundle = root.join("Local.APP");
    let immutable = root.join("immutable.txt");
    let recent = root.join("recent.txt");
    let database = root.join("active.sqlite");
    let wal = root.join("active.sqlite-wal");
    let empty = root.join("empty");
    let hidden = root.join(".hidden");

    for path in [&kept, &hardlink_a, &immutable, &database, &wal, &hidden] {
        create(path, &vec![b'x'; PAGE]);
        make_old(path);
    }
    symlink(&kept, &link).unwrap();
    fs::hard_link(&hardlink_a, &hardlink_b).unwrap();
    fs::create_dir(&bundle).unwrap();
    create(&bundle.join("payload"), b"bundle contents");
    create(&recent, b"actively written");
    create(&empty, b"");
    assert!(Command::new("/usr/bin/chflags")
        .arg("uchg")
        .arg(&immutable)
        .status()
        .unwrap()
        .success());
    let _clear = ClearImmutable(immutable.clone());
    assert!(stat(&immutable).is_immutable);

    let result = scan(std::slice::from_ref(&root), Options::default()).unwrap();
    assert_eq!(
        result
            .candidates
            .iter()
            .map(|entry| &entry.path)
            .collect::<Vec<_>>(),
        [&kept]
    );
    for (path, reason) in [
        (&link, SkipReason::Symlink),
        (&hardlink_a, SkipReason::HardLink),
        (&hardlink_b, SkipReason::HardLink),
        (&bundle, SkipReason::Bundle),
        (&immutable, SkipReason::Immutable),
        (&recent, SkipReason::Recent),
        (&database, SkipReason::SqliteActive),
        (&wal, SkipReason::SqliteActive),
        (&empty, SkipReason::Empty),
        (&hidden, SkipReason::Hidden),
    ] {
        assert!(
            result
                .skipped
                .iter()
                .any(|entry| &entry.path == path && entry.reason == reason),
            "missing {reason} for {path:?} in {:?}",
            result.skipped
        );
    }
    assert!(!result
        .skipped
        .iter()
        .any(|entry| entry.path == bundle.join("payload")));
    assert!(fs::symlink_metadata(&link).unwrap().is_symlink());
    assert_eq!(stat(&hardlink_a).nlink, 2);

    let via_link = root.join("folder-link");
    std::os::unix::fs::symlink(&root, &via_link).unwrap();
    let result = scan(
        &[via_link.join("old.txt"), bundle.join("payload")],
        Options::default(),
    )
    .unwrap();
    assert!(result.candidates.is_empty(), "{result:?}");
    assert!(result
        .skipped
        .iter()
        .any(|entry| entry.reason == SkipReason::Symlink));
    assert!(result
        .skipped
        .iter()
        .any(|entry| entry.reason == SkipReason::Bundle));
}

#[test]
fn scanner_excludes_shared_blocks_and_sparse_holes() {
    use ketodisk::scanner::{scan, Options, SkipReason};

    let (_dir, root) = scanner_fixture();
    let source = root.join("shared-source");
    let clone = root.join("shared-clone");
    let sparse = root.join("sparse");
    create(&source, &vec![b'x'; MIB]);
    make_old(&source);
    apfs::clone_to_new_stage(&source, &clone).unwrap();
    create(&sparse, &vec![0x47; MIB]);
    let file = OpenOptions::new().write(true).open(&sparse).unwrap();
    // SAFETY: Zero initializes the integral fields, including flags and padding.
    let mut hole: libc::fpunchhole_t = unsafe { std::mem::zeroed() };
    hole.fp_offset = (MIB / 4) as i64;
    hole.fp_length = (MIB / 2) as i64;
    // SAFETY: The descriptor is live and the command takes a pointer to fpunchhole_t.
    assert_eq!(
        unsafe { libc::fcntl(file.as_raw_fd(), libc::F_PUNCHHOLE, &hole) },
        0
    );
    file.sync_all().unwrap();
    make_old(&sparse);
    assert!(apfs::has_sparse_holes(&sparse).unwrap());

    let options = Options {
        min_age: Duration::ZERO,
        ..Options::default()
    };
    let result = scan(&[root], options).unwrap();
    assert!(result.candidates.is_empty(), "{result:?}");
    assert_eq!(result.skipped.len(), 3);
    for entry in result.skipped {
        let expected = if entry.path == sparse {
            SkipReason::Sparse
        } else {
            SkipReason::AlreadyCloned
        };
        assert_eq!(entry.reason, expected, "{entry:?}");
    }
}

#[test]
fn inspect_command_reads_apfs_file_and_directory_diagnostics() {
    let (_dir, root) = scanner_fixture();
    let file = root.join("file");
    create(&file, b"known bytes");
    for path in [file, root] {
        let output = Command::new(env!("CARGO_BIN_EXE_ketodisk"))
            .arg("inspect")
            .arg(path)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        let output = String::from_utf8(output.stdout).unwrap();
        for key in [
            "APFS volume",
            "Logical size",
            "st_blocks",
            "Private allocation",
            "Clone ID",
            "UF_COMPRESSED       false",
            "SF_DATALESS         false",
            "Compression ratio",
        ] {
            assert!(output.contains(key), "{output}");
        }
    }
}

fn engine_fixture() -> (tempfile::TempDir, PathBuf, PathBuf) {
    let (dir, root) = scanner_fixture();
    let inputs = root.join("inputs");
    fs::create_dir(&inputs).unwrap();
    (dir, root, inputs)
}

fn engine_scan(inputs: &Path) -> ketodisk::scanner::Scan {
    let options = ketodisk::scanner::Options {
        min_age: Duration::ZERO,
        ..Default::default()
    };
    ketodisk::scanner::scan(&[inputs.to_owned()], options).unwrap()
}

fn patterned(length: usize, repeat: usize) -> Vec<u8> {
    let mut state = 0xedca_f381_u32;
    let mut bytes = vec![0; length];
    for run in bytes.chunks_mut(repeat) {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        run.fill(state as u8);
    }
    bytes
}

#[test]
fn planner_compresses_exact_duplicates_once_and_clones_the_compressed_fork() {
    use ketodisk::engine::{self, Strategy};
    use ketodisk::scanner::Candidate;

    let (_dir, root, inputs) = engine_fixture();
    let first = inputs.join("a");
    let second = inputs.join("b");
    let bytes = vec![0x71; 5 * MIB];
    create(&first, &bytes);
    create(&second, &bytes);
    let scan = engine_scan(&inputs);
    let plan = engine::plan(&scan, engine::Options::default());
    assert!(plan.issues.is_empty(), "{plan:?}");
    let [group] = plan.groups.as_slice() else {
        panic!("{plan:?}")
    };
    let Strategy::Exact {
        canonical,
        members,
        compress: true,
    } = &group.strategy
    else {
        panic!("{plan:?}")
    };
    assert_eq!(members.len(), 2);
    let expected = hash(&first);
    let compressed = root.join(".ketodisk.tmp.compressed");
    create(&compressed, &[]);
    engine::compress::stage(&scan.candidates[*canonical], &compressed).unwrap();
    let candidate = Candidate {
        path: compressed.clone(),
        stat: stat(&compressed),
    };
    assert!(candidate.stat.is_compressed);
    let clone = root.join(".ketodisk.tmp.fork-clone");
    engine::dedupe::stage(&candidate, &clone).unwrap();

    let after = stat(&compressed).allocation.unwrap();
    let duplicate = stat(&clone);
    assert!(duplicate.is_compressed);
    assert_eq!(duplicate.allocation.unwrap().may_share_blocks, Some(true));
    assert_eq!(after.may_share_blocks, Some(true));
    assert_eq!(after.clone_id, duplicate.allocation.unwrap().clone_id);
    assert!(duplicate.blocks * 512 < group.baseline);
    assert_eq!(hash(&compressed), expected);
    assert_eq!(hash(&clone), expected);
    assert_eq!(hash(&second), expected);
}

#[test]
fn apply_accounts_for_every_exact_duplicate_if_canonical_staging_is_skipped() {
    use ketodisk::engine::{self, Strategy};
    use std::sync::atomic::{AtomicUsize, Ordering};

    let (_dir, _root, inputs) = engine_fixture();
    for name in ["a", "b", "c"] {
        create(&inputs.join(name), &vec![b'k'; MIB]);
    }
    let scan = engine_scan(&inputs);
    let plan = engine::plan(&scan, Default::default());
    let [group] = plan.groups.as_slice() else {
        panic!("{plan:?}")
    };
    let Strategy::Exact {
        canonical,
        compress: true,
        ..
    } = group.strategy
    else {
        panic!("{plan:?}")
    };
    let canonical = &scan.candidates[canonical].path;
    fs::set_permissions(canonical, PermissionsExt::from_mode(0o400)).unwrap();

    let updates = AtomicUsize::new(0);
    let report = engine::apply::execute(&scan, &plan, Duration::ZERO, 2, |_| {
        updates.fetch_add(1, Ordering::Relaxed);
    })
    .unwrap();
    assert_eq!(updates.into_inner(), 3);
    assert_eq!(report.files.len(), 3);
    for entry in report.files {
        assert_eq!(entry.status, "skipped");
        let reason = if Path::new(&entry.path) == canonical {
            "ConcurrentWrite"
        } else {
            "canonical_compression_unavailable"
        };
        assert_eq!(entry.reason.as_deref(), Some(reason));
    }
    for candidate in &scan.candidates {
        assert_eq!(stat(&candidate.path).ino, candidate.stat.ino);
    }
}

#[test]
fn planner_assigns_no_savings_to_files_with_existing_clones() {
    let (_dir, _root, inputs) = engine_fixture();
    let original = inputs.join("a");
    let clone = inputs.join("b");
    create(&original, &vec![b'x'; MIB]);
    apfs::clone_to_new_stage(&original, &clone).unwrap();
    let before = [stat(&original), stat(&clone)];
    let scan = engine_scan(&inputs);
    let plan = ketodisk::engine::plan(&scan, Default::default());
    assert!(plan.groups.is_empty(), "{plan:?}");
    assert_eq!(scan.skipped.len(), 2);
    assert!(scan
        .skipped
        .iter()
        .all(|entry| entry.reason == ketodisk::scanner::SkipReason::AlreadyCloned));
    for (file, expected) in [original, clone].iter().zip(before) {
        assert!(stat(file).same_version(&expected));
    }
}

fn verify_near_cluster(append: bool) {
    use ketodisk::engine::{self, Strategy};

    let (_dir, root, inputs) = engine_fixture();
    let original = patterned(4 * MIB, 1);
    create(&inputs.join("a"), &original);
    let mut version = original;
    for (id, name) in ["b", "c"].into_iter().enumerate() {
        if append {
            version.extend(patterned(256 * KIB, 1));
        } else {
            for page in (8 + id..4 * MIB / PAGE).step_by(20) {
                version[page * PAGE..(page + 1) * PAGE].fill((page >> 3) as u8);
            }
        }
        create(&inputs.join(name), &version);
    }
    let scan = engine_scan(&inputs);
    let plan = engine::plan(&scan, Default::default());
    assert!(plan.issues.is_empty(), "{plan:?}");
    let [group] = plan.groups.as_slice() else {
        panic!("{plan:?}")
    };
    let Strategy::Near { base, edits } = &group.strategy else {
        panic!("{plan:?}")
    };
    assert_eq!(edits.len(), 2);
    assert_eq!(*base, 0);
    let base = &scan.candidates[*base];
    let base_hash = hash(&base.path);
    let mut private = 0;
    let mut allocated = stat(&base.path).blocks * 512;
    for edit in edits {
        let target = &scan.candidates[edit.target];
        let stage = root.join(format!(".ketodisk.tmp.near-{}", edit.target));
        engine::neardup::stage(base, target, edit, &stage).unwrap();
        assert_eq!(hash(&stage), hash(&target.path));
        let stat = stat(&stage).allocation.unwrap();
        private += stat.private_size;
        // Every stage is directly cloned from this base, so its private bytes
        // add to the union. Extents still shared with the base count once.
        allocated += stat.private_size;
    }
    private += stat(&base.path).allocation.unwrap().private_size;
    assert_eq!(hash(&base.path), base_hash);
    assert!(
        private * 2 < group.baseline,
        "private {private} vs {}",
        group.baseline
    );
    assert!(
        allocated * 2 < group.baseline,
        "total {allocated} vs {}",
        group.baseline
    );
}

#[test]
fn append_only_near_duplicates_reduce_physical_allocation() {
    verify_near_cluster(true);
}

#[test]
fn page_modified_near_duplicates_reduce_physical_allocation() {
    verify_near_cluster(false);
}

#[test]
fn byte_shifted_files_use_compression_only_when_beneficial() {
    use ketodisk::engine::{self, Strategy};

    let (_dir, _root, inputs) = engine_fixture();
    for (prefix, repeat) in [("cold", 64), ("random", 1)] {
        let data = patterned(4 * MIB, repeat);
        let mut shifted = Vec::with_capacity(data.len());
        shifted.push(data[0] ^ 0xaa);
        shifted.extend(&data[..data.len() - 1]);
        create(&inputs.join(format!("{prefix}-a")), &data);
        create(&inputs.join(format!("{prefix}-b")), &shifted);
    }
    let scan = engine_scan(&inputs);
    let plan = engine::plan(&scan, Default::default());
    assert!(plan.issues.is_empty(), "{plan:?}");
    assert_eq!(plan.incompressible.len(), 2, "{plan:?}");
    assert_eq!(plan.groups.len(), 2, "{plan:?}");
    for group in plan.groups {
        let Strategy::Compression { target } = group.strategy else {
            panic!("{group:?}")
        };
        assert!(scan.candidates[target]
            .path
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .starts_with("cold-"));
    }
}

#[test]
fn compression_stage_rejects_a_private_size_drop_without_physical_savings() {
    use ketodisk::engine::compress;
    use ketodisk::scanner::Candidate;

    let (_dir, root) = fixture();
    let original = root.join("incompressible");
    let stage = root.join(".ketodisk.tmp.incompressible");
    create(&original, &patterned(MIB, 1));
    create(&stage, &[]);
    let before = stat(&original);
    let candidate = Candidate {
        path: original.clone(),
        stat: before,
    };
    let error = compress::stage(&candidate, &stage).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("did not save the required APFS allocation"),
        "{error}"
    );
    let after = stat(&stage);
    assert!(after.allocation.unwrap().private_size < before.allocation.unwrap().private_size);
    assert!(after.blocks >= before.blocks);
    assert_eq!(hash(&original), hash(&stage));
    assert!(stat(&original).same_version(&before));
}
