#![cfg(target_os = "macos")]

use ketodisk::apfs;
use ketodisk::engine::{apply, compress, dedupe, neardup};
use ketodisk::scanner::Candidate;
use std::ffi::CStr;
use std::fs::{self, File, FileTimes, OpenOptions};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{symlink, FileExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

fn fixture() -> (tempfile::TempDir, PathBuf) {
    apfs::init_io_policy().unwrap();
    let dir = tempfile::Builder::new()
        .prefix("ketodisk-fault-")
        .tempdir()
        .unwrap();
    let root = dir.path().canonicalize().unwrap();
    assert!(apfs::is_apfs(&root).unwrap());
    (dir, root)
}

fn candidate(path: &Path) -> Candidate {
    Candidate {
        path: path.to_owned(),
        stat: apfs::stat(path).unwrap(),
    }
}

#[test]
fn stage_verifier_rejects_same_length_content_mismatch() {
    let (_dir, root) = fixture();
    let original = root.join("original");
    let stage = root.join(".ketodisk.tmp.mismatch");
    fs::write(&original, b"original contents").unwrap();
    fs::write(&stage, b"different content").unwrap();
    let target = candidate(&original);

    let error = apply::verify_stage(&target, &stage).unwrap_err();

    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert!(error.to_string().contains("SHA-256"));
    assert_eq!(fs::read(&original).unwrap(), b"original contents");
    assert!(apfs::stat(&original).unwrap().same_version(&target.stat));
}

#[test]
fn stage_verifier_rejects_a_writer_that_changes_the_scanned_file() {
    let (_dir, root) = fixture();
    let original = root.join("original");
    let stage = root.join(".ketodisk.tmp.writer");
    fs::write(&original, b"old bytes").unwrap();
    fs::write(&stage, b"old bytes").unwrap();
    let target = candidate(&original);
    fs::write(&original, b"new bytes").unwrap();

    let error = apply::verify_stage(&target, &stage).unwrap_err();

    assert_eq!(error.raw_os_error(), Some(libc::ESTALE));
    assert_eq!(fs::read(&original).unwrap(), b"new bytes");
    assert_eq!(fs::read(&stage).unwrap(), b"old bytes");
}

#[test]
fn stage_verifier_rejects_a_read_only_target() {
    let (_dir, root) = fixture();
    let original = root.join("original");
    let stage = root.join(".ketodisk.tmp.read-only");
    fs::write(&original, b"unchanged").unwrap();
    fs::write(&stage, b"unchanged").unwrap();
    fs::set_permissions(&original, fs::Permissions::from_mode(0o444)).unwrap();
    let target = candidate(&original);

    let error = apply::verify_stage(&target, &stage).unwrap_err();

    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    assert!(apfs::stat(&original).unwrap().same_version(&target.stat));
}

#[test]
fn stage_verifier_rejects_a_target_with_a_write_denial_acl() {
    // Superuser access bypasses discretionary ACL checks.
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let (_dir, root) = fixture();
    let original = root.join("original");
    let stage = root.join(".ketodisk.tmp.acl-denied");
    fs::write(&original, b"unchanged").unwrap();
    fs::write(&stage, b"unchanged").unwrap();
    assert!(std::process::Command::new("/bin/chmod")
        .args(["+a", "everyone deny write"])
        .arg(&original)
        .status()
        .unwrap()
        .success());
    let target = candidate(&original);
    let previous_stage = apfs::stat(&stage).unwrap();
    assert_ne!(target.stat.mode & 0o222, 0);

    let error = apply::verify_stage(&target, &stage).unwrap_err();

    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    assert!(apfs::stat(&original).unwrap().same_version(&target.stat));
    assert!(apfs::stat(&stage).unwrap().same_version(&previous_stage));
}

#[test]
fn stage_verifier_rejects_a_hard_link_added_after_scan() {
    let (_dir, root) = fixture();
    let original = root.join("original");
    let stage = root.join(".ketodisk.tmp.hardlink");
    let alias = root.join("alias");
    fs::write(&original, b"unchanged").unwrap();
    fs::write(&stage, b"unchanged").unwrap();
    let target = candidate(&original);
    let previous_stage = apfs::stat(&stage).unwrap();
    fs::hard_link(&original, &alias).unwrap();

    let error = apply::verify_stage(&target, &stage).unwrap_err();

    assert_eq!(error.raw_os_error(), Some(libc::ESTALE));
    for path in [&original, &alias] {
        let stat = apfs::stat(path).unwrap();
        assert_eq!(stat.nlink, 2);
        assert_eq!(stat.ino, target.stat.ino);
        assert_eq!(fs::read(path).unwrap(), b"unchanged");
    }
    assert!(apfs::stat(&stage).unwrap().same_version(&previous_stage));
}

#[test]
fn stage_verifier_rejects_a_symlink_substituted_after_scan() {
    let (_dir, root) = fixture();
    let original = root.join("original");
    let stage = root.join(".ketodisk.tmp.symlink");
    let saved = root.join("saved");
    let sensitive = root.join("sensitive");
    fs::write(&original, b"unchanged").unwrap();
    fs::write(&stage, b"unchanged").unwrap();
    fs::write(&sensitive, b"sensitive").unwrap();
    let target = candidate(&original);
    let previous_stage = apfs::stat(&stage).unwrap();
    let previous_sensitive = apfs::stat(&sensitive).unwrap();
    fs::rename(&original, &saved).unwrap();
    symlink(&sensitive, &original).unwrap();

    let error = apply::verify_stage(&target, &stage).unwrap_err();

    assert_eq!(error.raw_os_error(), Some(libc::ESTALE));
    assert_eq!(fs::read_link(&original).unwrap(), sensitive);
    assert!(apfs::stat(&sensitive)
        .unwrap()
        .same_version(&previous_sensitive));
    assert_eq!(fs::read(&sensitive).unwrap(), b"sensitive");
    assert_eq!(fs::read(&saved).unwrap(), b"unchanged");
    assert!(apfs::stat(&stage).unwrap().same_version(&previous_stage));
}

#[test]
fn stage_verifier_rejects_an_immutable_target() {
    let (_dir, root) = fixture();
    let original = root.join("original");
    let stage = root.join(".ketodisk.tmp.immutable");
    fs::write(&original, b"unchanged").unwrap();
    fs::write(&stage, b"unchanged").unwrap();
    let chflags = |flag: &str| {
        assert!(std::process::Command::new("/usr/bin/chflags")
            .arg(flag)
            .arg(&original)
            .status()
            .unwrap()
            .success());
    };
    let previous_stage = apfs::stat(&stage).unwrap();
    chflags("uchg");
    let target = candidate(&original);
    let result = apply::verify_stage(&target, &stage);
    let after = apfs::stat(&original);
    chflags("nouchg");

    assert_eq!(result.unwrap_err().raw_os_error(), Some(libc::ESTALE));
    let after = after.unwrap();
    assert!(after.is_immutable);
    assert!(after.same_version(&target.stat));
    assert!(apfs::stat(&stage).unwrap().same_version(&previous_stage));
}

#[test]
fn a_new_sqlite_sidecar_blocks_stage_verification() {
    let (_dir, root) = fixture();
    let original = root.join("database.sqlite");
    let stage = root.join(".ketodisk.tmp.sqlite");
    let wal = root.join("database.sqlite-wal");
    fs::write(&original, b"database bytes").unwrap();
    fs::write(&stage, b"database bytes").unwrap();
    let target = candidate(&original);
    let previous_stage = apfs::stat(&stage).unwrap();
    fs::write(&wal, b"new WAL").unwrap();

    let error = apply::verify_stage(&target, &stage).unwrap_err();

    assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
    assert!(apfs::stat(&original).unwrap().same_version(&target.stat));
    assert!(apfs::stat(&stage).unwrap().same_version(&previous_stage));
    assert_eq!(fs::read(&wal).unwrap(), b"new WAL");
}

const ATTRIBUTES: [(&CStr, &[u8]); 3] = [
    (c"com.apple.FinderInfo", b"TEXTttxt\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0"),
    (c"com.apple.metadata:_kMDItemUserTags", b"bplist00\xa1\x01\x53Red\x08\x0a\0\0\0\0\0\0\x01\x01\0\0\0\0\0\0\0\x02\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\x0e"),
    (c"user.ketodisk.metadata-proof", b"nonempty\0value"),
];

fn seed_metadata(path: &Path) {
    let file = OpenOptions::new().write(true).open(path).unwrap();
    for (name, value) in ATTRIBUTES {
        // SAFETY: The descriptor, name and value live through the call.
        let status = unsafe {
            libc::fsetxattr(
                file.as_raw_fd(),
                name.as_ptr(),
                value.as_ptr().cast(),
                value.len(),
                0,
                0,
            )
        };
        assert_eq!(status, 0, "{}", io::Error::last_os_error());
    }
    let timestamp = SystemTime::UNIX_EPOCH + Duration::new(1_700_001_000, 397_478_521);
    file.set_times(FileTimes::new().set_modified(timestamp))
        .unwrap();
}

fn verify_metadata(verified: &apply::VerifiedStage, stage: &Path) {
    assert_eq!(verified.original.birthtime, verified.replacement.birthtime);
    assert_eq!(verified.original.mtime, verified.replacement.mtime);
    let file = apfs::open_read(stage).unwrap();
    for (name, value) in ATTRIBUTES {
        let mut result = vec![0u8; value.len()];
        // SAFETY: The descriptor, attribute name and writable buffer are live.
        let count = unsafe {
            libc::fgetxattr(
                file.as_raw_fd(),
                name.as_ptr(),
                result.as_mut_ptr().cast(),
                result.len(),
                0,
                0,
            )
        };
        assert_eq!(
            count,
            value.len() as isize,
            "{name:?}: {}",
            io::Error::last_os_error()
        );
        assert_eq!(result, value);
    }
}

#[test]
fn all_engine_stages_preserve_nonempty_metadata_and_verify_sha256() {
    let (_dir, root) = fixture();
    let base = root.join("base");
    let original = root.join("original");
    let content = vec![b'q'; 512 * 1024];
    write_synced(&original, &content);
    write_synced(&base, &content);
    seed_metadata(&original);
    let target = candidate(&original);

    let exact_stage = root.join(".ketodisk.tmp.exact");
    let compressed_stage = root.join(".ketodisk.tmp.compress");
    dedupe::stage(&candidate(&base), &exact_stage).unwrap();
    File::create_new(&compressed_stage).unwrap();
    compress::stage(&target, &compressed_stage).unwrap();
    for stage in [&exact_stage, &compressed_stage] {
        let verified = apply::verify_stage(&target, stage).unwrap();
        verify_metadata(&verified, stage);
    }

    let near_base = root.join("near-base");
    let mut version = content;
    version[4096..8192].fill(b'a');
    write_synced(&near_base, &version);
    let near_stage = root.join(".ketodisk.tmp.near");
    let patch = neardup::Edit {
        target: 0,
        ranges: std::iter::once(4096..8192).collect(),
        allocated_bytes: 4096,
    };
    neardup::stage(&candidate(&near_base), &target, &patch, &near_stage).unwrap();
    verify_metadata(
        &apply::verify_stage(&target, &near_stage).unwrap(),
        &near_stage,
    );
    assert!(apfs::stat(&original).unwrap().same_version(&target.stat));
}

#[test]
fn rename_swap_leaves_an_existing_writer_attached_to_the_displaced_inode() {
    let (_dir, root) = fixture();
    let original = root.join("original");
    let stage = root.join(".ketodisk.tmp.swap-window");
    fs::write(&original, b"old bytes").unwrap();
    fs::write(&stage, b"old bytes").unwrap();
    let writer = OpenOptions::new().write(true).open(&original).unwrap();
    let target = candidate(&original);
    let verified = apply::verify_stage(&target, &stage).unwrap();

    assert!(apfs::stat(&original)
        .unwrap()
        .same_version(&verified.original));
    apfs::rename_swap(&stage, &original).unwrap();
    writer.write_all_at(b"new bytes", 0).unwrap();
    writer.sync_all().unwrap();

    // A writer can report success while changing only the displaced inode.
    // Recover both fixture entries with the reverse swap before dropping them.
    let visible = fs::read(&original).unwrap();
    let displaced = fs::read(&stage).unwrap();
    apfs::rename_swap(&stage, &original).unwrap();
    assert_eq!(visible, b"old bytes");
    assert_eq!(displaced, b"new bytes");
    assert_eq!(fs::read(&original).unwrap(), b"new bytes");
}

#[test]
fn rename_swap_does_not_compare_the_target_version() {
    let (_dir, root) = fixture();
    let original = root.join("original");
    let stage = root.join(".ketodisk.tmp.check-window");
    fs::write(&original, b"old bytes").unwrap();
    fs::write(&stage, b"old bytes").unwrap();
    let writer = OpenOptions::new().write(true).open(&original).unwrap();
    let verified = apply::verify_stage(&candidate(&original), &stage).unwrap();
    assert!(apfs::stat(&original)
        .unwrap()
        .same_version(&verified.original));
    writer.write_all_at(b"new bytes", 0).unwrap();
    writer.sync_all().unwrap();

    apfs::rename_swap(&stage, &original).unwrap();

    let visible = fs::read(&original).unwrap();
    let displaced = fs::read(&stage).unwrap();
    apfs::rename_swap(&stage, &original).unwrap();
    assert_eq!(visible, b"old bytes");
    assert_eq!(displaced, b"new bytes");
    assert_eq!(fs::read(&original).unwrap(), b"new bytes");
}

#[test]
fn rename_swap_rejects_a_symlinked_parent_in_either_path() {
    let (_dir, root) = fixture();
    let original = root.join("original");
    let stage = root.join(".ketodisk.tmp.parent-link");
    let alias = root.join("alias");
    fs::write(&original, b"original").unwrap();
    fs::write(&stage, b"stage").unwrap();
    symlink(&root, &alias).unwrap();
    let aliased_stage = alias.join(stage.file_name().unwrap());
    let aliased_original = alias.join(original.file_name().unwrap());

    for (source, target) in [(&aliased_stage, &original), (&stage, &aliased_original)] {
        let error = apfs::rename_swap(source, target).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::ELOOP));
    }
    assert_eq!(fs::read(&original).unwrap(), b"original");
    assert_eq!(fs::read(&stage).unwrap(), b"stage");
    assert_eq!(fs::read_link(&alias).unwrap(), root);
}

#[test]
fn rename_swap_preflight_rejects_a_symlink_as_either_final_entry() {
    let (_dir, root) = fixture();
    let regular = root.join("regular");
    let link = root.join("link");
    let sensitive = root.join("sensitive");
    fs::write(&regular, b"regular").unwrap();
    fs::write(&sensitive, b"sensitive").unwrap();
    symlink(&sensitive, &link).unwrap();

    for (source, target) in [(&link, &regular), (&regular, &link)] {
        let error = apfs::rename_swap(source, target).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::ELOOP));
    }
    assert_eq!(fs::read_link(&link).unwrap(), sensitive);
    assert_eq!(fs::read(&regular).unwrap(), b"regular");
    assert_eq!(fs::read(&sensitive).unwrap(), b"sensitive");
}

#[test]
fn rename_swap_leaves_a_shared_writable_mapping_attached_after_descriptor_close() {
    use sha2::{Digest, Sha256};
    use std::ffi::c_void;

    struct Mapping(*mut c_void, usize);
    impl Drop for Mapping {
        fn drop(&mut self) {
            // SAFETY: This guard owns the live mapping and unmaps it once.
            unsafe { libc::munmap(self.0, self.1) };
        }
    }

    let (_dir, root) = fixture();
    let original = root.join("original");
    let stage = root.join(".ketodisk.tmp.mapped");
    let old = [b'a'; 4096];
    let new = [b'z'; 4096];
    fs::write(&original, old).unwrap();
    fs::write(&stage, old).unwrap();
    let writer = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&original)
        .unwrap();
    // SAFETY: The descriptor names a private fixture file of at least old.len() bytes.
    let address = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            old.len(),
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED,
            writer.as_raw_fd(),
            0,
        )
    };
    assert_ne!(address, libc::MAP_FAILED, "{}", io::Error::last_os_error());
    let mapping = Mapping(address, old.len());
    drop(writer);
    let verified = apply::verify_stage(&candidate(&original), &stage).unwrap();
    assert!(apfs::stat(&original)
        .unwrap()
        .same_version(&verified.original));

    apfs::rename_swap(&stage, &original).unwrap();
    // Mimic a final cleanup check after the swap. The displaced inode still
    // has the expected bytes and version at this point.
    let displaced_version = apfs::stat(&stage).unwrap();
    assert_eq!(displaced_version.ino, verified.original.ino);
    let digest: [u8; 32] = Sha256::digest(fs::read(&stage).unwrap()).into();
    assert_eq!(digest, verified.sha256);
    assert!(apfs::stat(&stage).unwrap().same_version(&displaced_version));

    // SAFETY: The non-overlapping source and writable map are both valid for new.len().
    unsafe { std::ptr::copy_nonoverlapping(new.as_ptr(), mapping.0.cast(), new.len()) };
    // SAFETY: The map is still live and covers mapping.1 bytes.
    assert_eq!(
        unsafe { libc::msync(mapping.0, mapping.1, libc::MS_SYNC) },
        0
    );
    let visible = fs::read(&original).unwrap();
    let displaced = fs::read(&stage).unwrap();
    apfs::rename_swap(&stage, &original).unwrap();
    assert_eq!(visible, old);
    assert_eq!(displaced, new);
    assert_eq!(fs::read(&original).unwrap(), new);
}

#[test]
fn doctor_reports_filesystem_snapshot_and_permission_checks_read_only() {
    let (_dir, root) = fixture();
    let named_like_stage = root.join(".ketodisk.tmp.12345.user-data");
    fs::write(&named_like_stage, b"unverified user data").unwrap();
    let before = apfs::stat(&named_like_stage).unwrap();
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_ketodisk"))
        .arg("doctor")
        .current_dir(root)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let output = String::from_utf8(output.stdout).unwrap();
    for expected in [
        "APFS support        available",
        "Read and search     available",
        "Write and search    available",
        "Local snapshots",
    ] {
        assert!(output.contains(expected), "{output}");
    }
    assert!(apfs::stat(&named_like_stage).unwrap().same_version(&before));
    assert_eq!(
        fs::read(&named_like_stage).unwrap(),
        b"unverified user data"
    );
}

fn journal_count(root: &Path) -> usize {
    fs::read_dir(root)
        .unwrap()
        .flatten()
        .filter(|item| {
            item.file_name()
                .to_string_lossy()
                .starts_with(".ketodisk.tmp.")
        })
        .count()
}

fn write_synced(path: &Path, bytes: &[u8]) {
    use std::io::Write;
    let mut file = File::create(path).unwrap();
    file.write_all(bytes).unwrap();
    file.sync_all().unwrap();
}

#[test]
fn transaction_aborts_and_cleans_stage_after_a_midstage_write() {
    let (_dir, root) = fixture();
    let original = root.join("file");
    let bytes = vec![b'x'; 512 * 1024];
    write_synced(&original, &bytes);
    let target = candidate(&original);
    let mut injected = false;
    let result = apply::replace(
        &target,
        apply::Transform::Compress,
        Duration::ZERO,
        |event| {
            if let apply::Event::StageCreated(_) = event {
                injected = true;
                fs::write(&original, b"writer wins").unwrap();
            }
        },
    )
    .unwrap();
    assert!(injected);
    assert!(matches!(result, apply::ResultKind::ConcurrentWrite));
    assert_eq!(fs::read(&original).unwrap(), b"writer wins");
    assert_eq!(apfs::stat(&original).unwrap().ino, target.stat.ino);
    assert_eq!(journal_count(&root), 0);
}

#[test]
fn transaction_rolls_back_postswap_drift_and_preserves_writer_bytes() {
    let (_dir, root) = fixture();
    let original = root.join("file");
    write_synced(&original, &vec![b'x'; 512 * 1024]);
    let target = candidate(&original);
    let mut injected = false;
    let result = apply::replace(
        &target,
        apply::Transform::Compress,
        Duration::ZERO,
        |event| {
            if let apply::Event::Swapped(displaced) = event {
                injected = true;
                fs::write(displaced, b"late writer wins").unwrap();
            }
        },
    )
    .unwrap();
    assert!(injected);
    assert!(matches!(result, apply::ResultKind::ConcurrentWrite));
    assert_eq!(fs::read(&original).unwrap(), b"late writer wins");
    assert_eq!(apfs::stat(&original).unwrap().ino, target.stat.ino);
    assert_eq!(journal_count(&root), 0);
}

#[test]
fn transaction_rolls_back_postswap_ctime_only_drift() {
    let (_dir, root) = fixture();
    let original = root.join("file");
    let data = vec![b'x'; 512 * 1024];
    write_synced(&original, &data);
    fs::set_permissions(&original, fs::Permissions::from_mode(0o644)).unwrap();
    let target = candidate(&original);
    let result = apply::replace(
        &target,
        apply::Transform::Compress,
        Duration::ZERO,
        |event| {
            if let apply::Event::Swapped(displaced) = event {
                let before = apfs::stat(displaced).unwrap();
                fs::set_permissions(displaced, fs::Permissions::from_mode(0o600)).unwrap();
                let after = apfs::stat(displaced).unwrap();
                assert_eq!((before.size, before.mtime), (after.size, after.mtime));
                assert_ne!(before.ctime, after.ctime);
            }
        },
    )
    .unwrap();
    assert!(matches!(result, apply::ResultKind::ConcurrentWrite));
    let after = apfs::stat(&original).unwrap();
    assert_eq!(after.ino, target.stat.ino);
    assert_eq!(after.mode & 0o777, 0o600);
    assert_eq!(fs::read(&original).unwrap(), data);
    assert_eq!(journal_count(&root), 0);
}

#[test]
fn unmodified_transaction_installs_stage_and_removes_displaced_inode() {
    let (_dir, root) = fixture();
    let original = root.join("file");
    let data = vec![b'x'; 512 * 1024];
    write_synced(&original, &data);
    let target = candidate(&original);
    let result =
        apply::replace(&target, apply::Transform::Compress, Duration::ZERO, |_| {}).unwrap();
    assert!(
        matches!(result, apply::ResultKind::Optimized { .. }),
        "{result:?}"
    );
    assert_eq!(fs::read(&original).unwrap(), data);
    assert_ne!(apfs::stat(&original).unwrap().ino, target.stat.ino);
    assert_eq!(journal_count(&root), 0);
}

#[test]
fn proc_holder_subprocess() {
    let Some(path) = std::env::var_os("KETODISK_TEST_HOLDER") else {
        return;
    };
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .unwrap();
    let mode = std::env::var("KETODISK_TEST_HOLDER_MODE").unwrap();
    let mut file = Some(file);
    let address = if mode == "mapping" {
        // SAFETY: The fixture is larger than one page and the descriptor is writable.
        let pointer = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                4096,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                file.as_ref().unwrap().as_raw_fd(),
                0,
            )
        };
        assert_ne!(pointer, libc::MAP_FAILED);
        drop(file.take());
        pointer
    } else {
        std::ptr::null_mut()
    };
    use std::io::{Read, Write};
    println!("HOLDER-READY");
    std::io::stdout().flush().unwrap();
    let _ = std::io::stdin().read(&mut [0]);
    if mode == "mapping" {
        // SAFETY: This is the still-live mapping allocated above.
        unsafe { libc::munmap(address, 4096) };
    }
    drop(file);
}

#[test]
fn transaction_skips_another_process_with_an_open_fd_or_writable_mapping() {
    use std::io::{BufRead, BufReader};
    use std::process::{Command, Stdio};
    let (_dir, root) = fixture();
    let original = root.join("file");
    let data = vec![b'x'; 512 * 1024];
    write_synced(&original, &data);
    let target = candidate(&original);
    for mode in ["fd", "mapping"] {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "proc_holder_subprocess", "--nocapture"])
            .env("KETODISK_TEST_HOLDER", &original)
            .env("KETODISK_TEST_HOLDER_MODE", mode)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut reader = BufReader::new(child.stdout.take().unwrap());
        assert!((&mut reader)
            .lines()
            .map_while(Result::ok)
            .any(|line| line == "HOLDER-READY"));
        let probe = apfs::open_elsewhere(&original).unwrap();
        let result = if probe == apfs::OpenElsewhere::Restricted {
            eprintln!("live {mode} probe has restricted visibility");
            None
        } else {
            let direct =
                apply::replace(&target, apply::Transform::Compress, Duration::ZERO, |_| {});
            let scan = ketodisk::scanner::Scan {
                candidates: vec![candidate(&original)],
                ..Default::default()
            };
            let plan = ketodisk::engine::plan(&scan, Default::default());
            let batched = apply::execute(&scan, &plan, Duration::ZERO, 2, |_| {});
            Some((direct, batched))
        };
        drop(child.stdin.take());
        for _ in reader.lines().map_while(Result::ok) {}
        assert!(child.wait().unwrap().success());
        if let Some((result, batched)) = result {
            assert_eq!(probe, apfs::OpenElsewhere::OpenByAnotherProcess, "{mode}");
            let result = result.unwrap();
            assert!(
                matches!(result, apply::ResultKind::OpenByAnotherProcess),
                "{mode}: {result:?}"
            );
            let report = batched.unwrap();
            assert_eq!(report.files.len(), 1, "{mode}: {report:?}");
            assert_eq!(
                report.files[0].reason.as_deref(),
                Some("OpenByAnotherProcess"),
                "{mode}"
            );
        }
        assert_eq!(fs::read(&original).unwrap(), data);
        assert_eq!(apfs::stat(&original).unwrap().ino, target.stat.ino);
        assert_eq!(journal_count(&root), 0);
    }
}

#[test]
fn crashed_transaction_subprocess() {
    let Some(path) = std::env::var_os("KETODISK_TEST_CRASH") else {
        return;
    };
    let target = candidate(Path::new(&path));
    let point = std::env::var("KETODISK_TEST_CRASH_POINT").unwrap();
    let actual = apply::replace(
        &target,
        apply::Transform::Compress,
        Duration::ZERO,
        |event| {
            if matches!(
                (point.as_str(), event),
                ("before", apply::Event::StageCreated(_)) | ("after", apply::Event::Swapped(_))
            ) {
                std::process::exit(77);
            }
        },
    );
    panic!("fault point not reached: {actual:?}");
}

#[test]
fn doctor_recovers_journaled_crashes_before_and_after_swap() {
    let (_dir, root) = fixture();
    let unrelated = root.join(".ketodisk.tmp.123.00000000000000000000000000000000");
    fs::write(&unrelated, b"user file with a similar name").unwrap();
    for point in ["before", "after"] {
        let original = root.join(point);
        let data = vec![b'x'; 512 * 1024];
        write_synced(&original, &data);
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .arg("--exact")
            .arg("crashed_transaction_subprocess")
            .env("KETODISK_TEST_CRASH", &original)
            .env("KETODISK_TEST_CRASH_POINT", point)
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(77));
        assert_eq!(journal_count(&root), 3);
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_ketodisk"))
            .args(["doctor", "--clean-temp"])
            .arg(&root)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        assert!(
            String::from_utf8_lossy(&output.stdout).contains("Recovered stages    1"),
            "{output:?}"
        );
        assert_eq!(fs::read(&original).unwrap(), data);
        assert_eq!(journal_count(&root), 1);
    }
    assert_eq!(
        fs::read(&unrelated).unwrap(),
        b"user file with a similar name"
    );
}

#[test]
fn doctor_retains_a_displaced_inode_with_new_bytes() {
    let (_dir, root) = fixture();
    let original = root.join("file");
    let data = vec![b'x'; 512 * 1024];
    write_synced(&original, &data);
    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "crashed_transaction_subprocess"])
        .env("KETODISK_TEST_CRASH", &original)
        .env("KETODISK_TEST_CRASH_POINT", "after")
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(77));
    let displaced = fs::read_dir(&root)
        .unwrap()
        .flatten()
        .map(|item| item.path())
        .find(|path| {
            path.file_name()
                .is_some_and(|name| name.to_string_lossy().starts_with(".ketodisk.tmp."))
                && path.extension().is_none_or(|extension| extension != "txn")
        })
        .unwrap();
    write_synced(&displaced, b"writer data after crash");
    let result = ketodisk::engine::recovery::clean_temps(&root).unwrap();
    assert_eq!(result.removed, 0);
    assert_eq!(result.retained.len(), 1);
    assert_eq!(fs::read(&original).unwrap(), data);
    assert_eq!(fs::read(&displaced).unwrap(), b"writer data after crash");
}
