use crate::{apfs, engine, scanner};
use rayon::prelude::*;
use std::collections::BTreeMap;
use std::fs::{self, File, FileTimes};
use std::io::{self, Write};
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime};

const MIB: usize = 1024 * 1024;
const PAGE: usize = 4096;
const TREE_FILE_BYTES: usize = 256 * 1024;
const DECMPFS_HEADER_BYTES: u64 = 16;
type Fixture = fn(&Path) -> io::Result<Vec<PathBuf>>;
const STANDARD_CASES: usize = 4;
const WORKLOADS: [(&str, &str, Fixture); 5] = [
    ("exact", "Exact duplicates", exact),
    ("append", "Append-only datasets", append),
    ("pages", "Page-modified images", pages),
    ("cold", "Cold developer tree", cold),
    ("stress", "Developer tree stress", stress),
];

pub fn prepare(path: &Path) -> io::Result<usize> {
    apfs::init_io_policy()?;
    let path = scanner::checked_path(path)?;
    let parent = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
    let (_, parent_stat, _) = scanner::inspect(parent)?;
    if parent_stat.is_dataless {
        return Err(io::Error::other("fixture parent is dataless"));
    }
    fs::create_dir(&path)?;
    let mut count = 0;
    for (dir, _, generate) in WORKLOADS.into_iter().take(STANDARD_CASES) {
        let root = path.join(dir);
        fs::create_dir(&root)?;
        count += generate(&root)?.len();
    }
    Ok(count)
}

pub fn run(work_dir: &Path, jobs: usize, out: &mut impl Write) -> io::Result<()> {
    if std::env::var_os("KETODISK_BENCH_PROFILE").is_some() {
        engine::profile::enable();
    }
    run_cases(
        work_dir,
        jobs,
        WORKLOADS.len(),
        &AtomicBool::new(false),
        out,
    )
    .map(|_| ())
}

#[derive(Default)]
pub(crate) struct Summary {
    pub verified: usize,
    pub reclaimed: u64,
}

pub(crate) fn demo(cancelled: &AtomicBool) -> io::Result<Summary> {
    run_cases(
        &std::env::temp_dir(),
        16,
        STANDARD_CASES,
        cancelled,
        &mut io::sink(),
    )
}

fn run_cases(
    work_dir: &Path,
    jobs: usize,
    workload_count: usize,
    cancelled: &AtomicBool,
    out: &mut impl Write,
) -> io::Result<Summary> {
    apfs::init_io_policy()?;
    let work_dir = scanner::checked_path(work_dir)?.canonicalize()?;
    let (_, stat, mount) = scanner::inspect(&work_dir)?;
    if stat.is_dataless {
        return Err(io::Error::other("benchmark work directory is dataless"));
    }
    let fixture = tempfile::Builder::new()
        .prefix("ketodisk-bench-")
        .tempdir_in(&work_dir)?;
    let mut cases = Vec::new();
    for (directory, name, generate) in WORKLOADS.into_iter().take(workload_count) {
        if cancelled.load(Ordering::Relaxed) {
            return Err(io::ErrorKind::Interrupted.into());
        }
        let root = fixture.path().join(directory);
        fs::create_dir(&root)?;
        let generated = Instant::now();
        let files = generate(&root)?;
        cases.push((directory, name, root, files, generated.elapsed()));
    }
    let free_before = apfs::volume_free_bytes(&mount)?;
    writeln!(out, "| Workload | SHA-256 | Physical before | Physical after | Reclaimed | Saved | Wall s | Input MiB/s | Peak RSS MiB |")?;
    writeln!(out, "|---|---:|---:|---:|---:|---:|---:|---:|---:|")?;
    let mut summary = Summary::default();
    let mut stress_end_to_end = None;
    let mut missed_budgets = Vec::new();
    for (directory, name, root, files, generation) in cases {
        if cancelled.load(Ordering::Relaxed) {
            return Err(io::ErrorKind::Interrupted.into());
        }
        let audited = Instant::now();
        let before = inspect_all(&files)?;
        let physical_before = footprint(&before)?;
        let start = Instant::now();
        let scan = scanner::scan_fixture(&root, &files, cancelled)?;
        if scan.candidates.len() != files.len() {
            return Err(io::Error::other(format!(
                "benchmark input directory is excluded or unreadable: {:?}",
                scan.skipped
            )));
        }
        let plan = engine::plan(&scan, engine::Options::default());
        if plan.groups.is_empty() || !plan.issues.is_empty() {
            return Err(io::Error::other(format!(
                "benchmark yielded no usable plan for {name}: {plan:?}"
            )));
        }
        let report =
            engine::apply::execute_files(&scan, &plan, Duration::ZERO, jobs, cancelled, |_| {})?;
        if cancelled.load(Ordering::Relaxed) {
            return Err(io::ErrorKind::Interrupted.into());
        }
        let elapsed = start.elapsed();
        let after = inspect_all(&files)?;
        let physical_after = footprint(&after)?;
        let hashes = before
            .iter()
            .zip(&after)
            .filter(|(before, after)| before.digest == after.digest)
            .count();
        if hashes != files.len() {
            return Err(io::Error::other(format!(
                "SHA-256 verification failed for {name}"
            )));
        }
        if let Some(entry) = report.iter().find(|entry| entry.status != "optimized") {
            return Err(io::Error::other(format!(
                "{name}: {} {} ({})",
                entry.status,
                entry.path,
                entry.reason.as_deref().unwrap_or("no reason reported")
            )));
        }
        let input: u64 = before.iter().map(|file| file.size).sum();
        if matches!(directory, "cold" | "stress") {
            let expected = if directory == "cold" { 32 } else { 1000 };
            if files.len() != expected
                || input != (expected * TREE_FILE_BYTES) as u64
                || report.len() != expected
                || after.iter().any(|file| !file.stat.is_compressed)
            {
                return Err(io::Error::other(format!(
                    "{name} must compress {expected} files of {TREE_FILE_BYTES} bytes each"
                )));
            }
        }
        if physical_after == 0 || physical_after > physical_before {
            return Err(io::Error::other(format!(
                "invalid physical footprint for {name}: {physical_before} → {physical_after}"
            )));
        }
        let reclaimed = physical_before - physical_after;
        summary.verified += hashes;
        summary.reclaimed += reclaimed;
        let seconds = elapsed.as_secs_f64();
        writeln!(
            out,
            "| {name} | {hashes}/{} | {} | {} | {} | {:.2}% | {seconds:.3} | {:.2} | {:.2} |",
            files.len(),
            byte_units(physical_before),
            byte_units(physical_after),
            byte_units(reclaimed),
            100. * reclaimed as f64 / physical_before as f64,
            input as f64 / MIB as f64 / seconds,
            peak_rss()? as f64 / MIB as f64
        )?;
        if workload_count == WORKLOADS.len()
            && directory == "cold"
            && elapsed >= Duration::from_millis(500)
        {
            missed_budgets.push(format!("{name} took {seconds:.3} s (limit < 0.5 s)"));
        }
        if directory == "stress" {
            let total = generation + audited.elapsed();
            stress_end_to_end = Some(total);
            if total >= Duration::from_secs(5) {
                missed_budgets.push(format!(
                    "{name} took {:.3} s end to end (limit < 5 s)",
                    total.as_secs_f64()
                ));
            }
        }
        out.flush()?;
        engine::profile::print(&mut io::stderr().lock())?;
    }
    let free_after = apfs::volume_free_bytes(&mount)?;
    if let Some(total) = stress_end_to_end {
        writeln!(
            out,
            "\nStress end-to-end including fixture generation and independent SHA-256 audits  {:.3} s",
            total.as_secs_f64()
        )?;
    }
    writeln!(
        out,
        "Volume statfs (OS-asynchronous, measured once on {})  {:+} B",
        mount.display(),
        i128::from(free_after) - i128::from(free_before)
    )?;
    writeln!(out, "Physical footprint counts unique mapped data blocks, each shared compressed fork once per clone ID, and decmpfs xattr storage. Filesystem metadata overhead is excluded.")?;
    if missed_budgets.is_empty() {
        Ok(summary)
    } else if std::env::var("KETODISK_BENCH_REPORT_TIMING").is_ok_and(|value| value == "1") {
        for miss in missed_budgets {
            writeln!(out, "Timing target missed: {miss}")?;
        }
        Ok(summary)
    } else {
        Err(io::Error::other(missed_budgets.join("; ")))
    }
}

fn byte_units(value: u64) -> String {
    format!("{value} B ({:.3} MiB)", value as f64 / MIB as f64)
}

struct Measured {
    size: u64,
    stat: apfs::Stat,
    ranges: Vec<(u64, u64)>,
    decmpfs: u64,
    digest: [u8; 32],
}

fn inspect_all(paths: &[PathBuf]) -> io::Result<Vec<Measured>> {
    paths
        .par_iter()
        .map(|path| {
            let stat = apfs::stat(path)?;
            let file = apfs::open_read(path)?;
            if !apfs::stat_fd(&file)?.same_version(&stat) {
                return Err(io::Error::from_raw_os_error(libc::ESTALE));
            }
            let (ranges, decmpfs) = if stat.is_compressed {
                (Vec::new(), apfs::decmpfs_xattr_size(&file)?)
            } else {
                (apfs::file_extents(&file)?, 0)
            };
            let digest = engine::apply::hash_path(path, &stat)?;
            Ok(Measured {
                size: stat.size,
                stat,
                ranges,
                decmpfs,
                digest,
            })
        })
        .collect()
}

fn footprint(files: &[Measured]) -> io::Result<u64> {
    let mut total = 0;
    let mut ranges = Vec::new();
    let mut compressed_forks = BTreeMap::new();
    for file in files {
        if file.stat.is_compressed {
            let allocated = file.stat.blocks * 512;
            if file.decmpfs > DECMPFS_HEADER_BYTES {
                // An inline value can fit in the inode record or take allocated
                // blocks. st_blocks already counts any external allocation.
                total += file.decmpfs.max(allocated);
                continue;
            }
            if file.decmpfs != DECMPFS_HEADER_BYTES || allocated == 0 {
                return Err(io::Error::other("compressed fork storage unavailable"));
            }
            let allocation = file
                .stat
                .allocation
                .ok_or_else(|| io::Error::other("clone ID unavailable"))?;
            let key = (file.stat.dev, allocation.clone_id);
            let fork = (allocated, file.digest);
            if let Some(prior) = compressed_forks.insert(key, fork) {
                if prior != fork {
                    return Err(io::Error::other("compressed clone representations differ"));
                }
            }
            total += file.decmpfs;
        } else {
            ranges.extend(
                file.ranges
                    .iter()
                    .map(|&(start, end)| (file.stat.dev, start, end)),
            );
        }
    }
    ranges.sort_unstable();
    let mut merged: Option<(u64, u64)> = None;
    for (device, start, end) in ranges {
        let overlap_end = match merged {
            Some((previous, stop)) if previous == device => start.max(stop),
            _ => start,
        };
        total += end.saturating_sub(overlap_end);
        merged = Some((device, end.max(overlap_end)));
    }
    Ok(total
        + compressed_forks
            .values()
            .map(|(bytes, _)| bytes)
            .sum::<u64>())
}

fn peak_rss() -> io::Result<u64> {
    let mut usage = std::mem::MaybeUninit::<libc::rusage>::uninit();
    // SAFETY: The output has the system layout and is read only after success.
    if unsafe { libc::getrusage(libc::RUSAGE_SELF, usage.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: A successful getrusage populated the whole output.
    Ok(unsafe { usage.assume_init() }.ru_maxrss as u64)
}

fn write_file(path: PathBuf, bytes: &[u8]) -> io::Result<PathBuf> {
    let mut file = File::create_new(&path)?;
    file.write_all(bytes)?;
    file.set_times(
        FileTimes::new().set_modified(SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000)),
    )?;
    // SAFETY: The live synthetic fixture descriptor is synchronized before measurement.
    if unsafe { libc::fsync(file.as_raw_fd()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(path)
}

fn next_random(state: &mut u32) -> u32 {
    *state ^= *state << 13;
    *state ^= *state >> 17;
    *state ^= *state << 5;
    *state
}

fn random_bytes(len: usize, mut state: u32) -> Vec<u8> {
    let mut buffer = vec![0u8; len];
    for chunk in buffer.chunks_mut(4) {
        chunk.copy_from_slice(&next_random(&mut state).to_le_bytes()[..chunk.len()]);
    }
    buffer
}

fn exact(root: &Path) -> io::Result<Vec<PathBuf>> {
    let text = b"{\"state\":\"settled\",\"events\":[\"open\",\"close\"],\"schema\":3}\n";
    let text = text.repeat(8 * MIB / text.len());
    let random = random_bytes(8 * MIB, 0x72ad_3e15);
    let mut files = Vec::new();
    for (suffix, content) in [("jsonl", text), ("bin", random)] {
        for idx in 0..3 {
            files.push(write_file(
                root.join(format!("duplicate-{idx}.{suffix}")),
                &content,
            )?);
        }
    }
    Ok(files)
}

fn append(root: &Path) -> io::Result<Vec<PathBuf>> {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut buffer = Vec::new();
    let mut state = 0x2e4a_269b;
    let mut files = Vec::new();
    for index in 0..48000 {
        write!(
            buffer,
            "{{\"sequence\":{index},\"source\":\"replica\",\"payload\":\""
        )?;
        for _ in 0..224 {
            buffer.push(ALPHABET[(next_random(&mut state) & 63) as usize]);
        }
        buffer.extend_from_slice(b"\"}\n");
        if matches!(index, 39999 | 43999 | 47999) {
            files.push(write_file(
                root.join(format!("events-{index}.jsonl")),
                &buffer,
            )?);
        }
    }
    Ok(files)
}

fn pages(root: &Path) -> io::Result<Vec<PathBuf>> {
    let base = random_bytes(16 * MIB, 0x1ade_f261);
    let mut files = vec![write_file(root.join("image-0.raw"), &base)?];
    for idx in 1..3 {
        let mut edited = base.clone();
        for page in (idx..edited.len() / PAGE).step_by(20) {
            edited[page * PAGE..(page + 1) * PAGE].fill((page ^ idx) as u8);
        }
        files.push(write_file(root.join(format!("image-{idx}.raw")), &edited)?);
    }
    Ok(files)
}

fn cold(root: &Path) -> io::Result<Vec<PathBuf>> {
    tree(root, 8)
}

fn stress(root: &Path) -> io::Result<Vec<PathBuf>> {
    tree(root, 250)
}

fn tree(root: &Path, per_component: usize) -> io::Result<Vec<PathBuf>> {
    let mut inputs = Vec::new();
    for component in ["src", "api-schema", "build-cache", "fixtures"] {
        let directory = root.join(component);
        fs::create_dir(&directory)?;
        for index in 0..per_component {
            inputs.push((
                component,
                index,
                directory.join(format!("module-{index}.jsonl")),
            ));
        }
    }
    inputs.into_par_iter().map(|(component, index, path)| {
            let line = format!("{{\"component\":\"{component}\",\"module\":{index},\"status\":\"loaded\",\"dependencies\":[\"core\",\"stdlib\"]}}\n");
            let mut bytes = line.as_bytes().repeat(TREE_FILE_BYTES / line.len());
            bytes.pop();
            bytes.resize(TREE_FILE_BYTES - 1, b' ');
            bytes.push(b'\n');
            write_file(path, &bytes)
    }).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn physical_footprint_includes_inline_decmpfs_without_data_blocks() {
        apfs::init_io_policy().unwrap();
        let fixture = tempfile::tempdir().unwrap();
        let dir = fixture.path().canonicalize().unwrap();
        let source = write_file(dir.join("uncompressed"), &[b'a'; 2048]).unwrap();
        let stage = dir.join("inline");
        File::create_new(&stage).unwrap();
        apfs::compress_to_empty_stage(&source, &stage).unwrap();
        let before = inspect_all(&[source]).unwrap();
        let after = inspect_all(&[stage]).unwrap();
        assert!(after[0].stat.is_compressed);
        assert_eq!(after[0].stat.blocks, 0);
        assert_eq!(before[0].digest, after[0].digest);
        let charged = footprint(&after).unwrap();
        assert_eq!(charged, after[0].decmpfs);
        assert!(charged > DECMPFS_HEADER_BYTES && charged < footprint(&before).unwrap());
    }

    #[test]
    fn physical_footprint_counts_shared_data_and_compressed_forks_once() {
        apfs::init_io_policy().unwrap();
        let fixture = tempfile::tempdir().unwrap();
        let dir = fixture.path().canonicalize().unwrap();
        let source = write_file(dir.join("data"), &vec![b'k'; MIB]).unwrap();
        let clone = dir.join("data-clone");
        apfs::clone_to_new_stage(&source, &clone).unwrap();
        let data = inspect_all(&[source.clone(), clone]).unwrap();
        assert_eq!(footprint(&data).unwrap(), MIB as u64);

        let compressed = dir.join("compressed");
        File::create_new(&compressed).unwrap();
        apfs::compress_to_empty_stage(&source, &compressed).unwrap();
        let clone = dir.join("compressed-clone");
        apfs::clone_to_new_stage(&compressed, &clone).unwrap();
        let fork = inspect_all(&[compressed, clone]).unwrap();
        assert_eq!(fork[0].digest, fork[1].digest);
        assert_eq!(fork[0].decmpfs, DECMPFS_HEADER_BYTES);
        assert!(fork[0].stat.blocks > 0);
        assert_eq!(
            footprint(&fork).unwrap(),
            fork[0].stat.blocks * 512 + 2 * DECMPFS_HEADER_BYTES
        );
    }
}
