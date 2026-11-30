pub mod interactive;

use crate::engine::{self, apply, Strategy};
use crate::scanner::Scan;
use serde::Serialize;
use std::collections::BTreeMap;
use std::io::{self, IsTerminal, Write};
use std::sync::Mutex;
use std::time::{Duration, Instant};

#[derive(Default, Serialize)]
pub struct Totals {
    pub groups: usize,
    pub files: usize,
    pub estimated_physical_savings: u64,
}

#[derive(Serialize)]
pub struct Preview {
    pub groups: BTreeMap<&'static str, Totals>,
    pub combined: Totals,
    pub skipped: BTreeMap<String, usize>,
    pub snapshots: Vec<VolumeNotice>,
}

#[derive(Serialize)]
pub struct VolumeNotice {
    pub mount: String,
    pub local_snapshots: Option<Vec<String>>,
    pub error: Option<String>,
}

pub fn preview(scan: &Scan, plan: &engine::Plan) -> Preview {
    let mut groups = BTreeMap::from([
        ("Exact clone", Totals::default()),
        ("Exact clone + LZFSE", Totals::default()),
        ("Near-duplicate clone", Totals::default()),
        ("LZFSE", Totals::default()),
    ]);
    let mut combined = Totals::default();
    for group in &plan.groups {
        let (name, files) = match &group.strategy {
            Strategy::Exact {
                members,
                compress: true,
                ..
            } => ("Exact clone + LZFSE", members.len()),
            Strategy::Exact { members, .. } => ("Exact clone", members.len() - 1),
            Strategy::Near { edits, .. } => ("Near-duplicate clone", edits.len()),
            Strategy::Compression { .. } => ("LZFSE", 1),
        };
        let row = groups.get_mut(name).unwrap();
        row.groups += 1;
        row.files += files;
        row.estimated_physical_savings += group.estimated_savings();
        combined.groups += 1;
        combined.files += files;
        combined.estimated_physical_savings += group.estimated_savings();
    }
    let mut skipped = BTreeMap::new();
    for entry in &scan.skipped {
        *skipped.entry(entry.reason.code().to_owned()).or_default() += 1;
    }
    if !plan.incompressible.is_empty() {
        skipped.insert("incompressible".into(), plan.incompressible.len());
    }
    if !plan.issues.is_empty() {
        skipped.insert("fingerprint_error".into(), plan.issues.len());
    }
    let snapshots = scan
        .volumes
        .values()
        .map(|volume| {
            use crate::apfs::snapshots::Status;
            let (local_snapshots, error) = match &volume.snapshots {
                Status::None => (Some(Vec::new()), None),
                Status::Present(names) => (Some(names.clone()), None),
                Status::Unknown(error) => (None, Some(error.clone())),
            };
            VolumeNotice {
                mount: volume.mount.to_string_lossy().into_owned(),
                local_snapshots,
                error,
            }
        })
        .collect();
    Preview {
        groups,
        combined,
        skipped,
        snapshots,
    }
}

fn bytes(value: u64) -> String {
    if value < 1024 {
        format!("{value} B")
    } else if value < 1024 * 1024 {
        format!("{:.1} KiB", value as f64 / 1024.)
    } else if value < 1024 * 1024 * 1024 {
        format!("{:.2} MiB", value as f64 / 1048576.)
    } else {
        format!("{:.2} GiB", value as f64 / 1073741824.)
    }
}

pub fn print_preview(
    out: &mut impl Write,
    preview: &Preview,
    scan: &Scan,
    plan: &engine::Plan,
    verbose: bool,
    color: bool,
) -> io::Result<()> {
    writeln!(
        out,
        "{:<25} {:>7} {:>7} {:>19}",
        "Strategy", "Groups", "Files", "Est. physical gain"
    )?;
    for (name, row) in &preview.groups {
        writeln!(
            out,
            "{name:<25} {:>7} {:>7} {:>19}",
            row.groups,
            row.files,
            bytes(row.estimated_physical_savings)
        )?;
    }
    let row = &preview.combined;
    let (on, off) = if color {
        ("\x1b[1;32m", "\x1b[0m")
    } else {
        ("", "")
    };
    writeln!(
        out,
        "{on}{:<25} {:>7} {:>7} {:>19}{off}",
        "Combined plan",
        row.groups,
        row.files,
        bytes(row.estimated_physical_savings)
    )?;
    if !preview.skipped.is_empty() {
        writeln!(out, "\n{:<25} {:>7}", "Skip reason", "Count")?;
        for (reason, count) in &preview.skipped {
            writeln!(out, "{reason:<25} {count:>7}")?;
        }
    }
    for volume in &preview.snapshots {
        if let Some(error) = &volume.error {
            writeln!(out, "Snapshots unknown on {} ({error})", volume.mount)?;
        }
        if let Some(names) = &volume.local_snapshots {
            if !names.is_empty() {
                writeln!(out, "{} local Time Machine snapshots on {}. Blocks can remain pinned until snapshots thin.", names.len(), volume.mount)?;
            }
        }
    }
    if verbose {
        for skipped in &scan.skipped {
            writeln!(out, "  {}  {}", skipped.reason, skipped.path.display())?;
        }
        for (id, error) in &plan.issues {
            writeln!(out, "  {error}  {}", scan.candidates[*id].path.display())?;
        }
    }
    Ok(())
}

pub fn print_report(out: &mut impl Write, report: &apply::Report, verbose: bool) -> io::Result<()> {
    let optimized = report
        .files
        .iter()
        .filter(|file| file.status == "optimized")
        .count();
    let failed = report
        .files
        .iter()
        .filter(|file| file.status == "failed")
        .count();
    let reclaimed = report
        .files
        .iter()
        .map(|file| file.physical_reclaimed)
        .sum();
    writeln!(
        out,
        "\n{optimized} optimized, {} skipped, {failed} failed",
        report.files.len() - optimized - failed
    )?;
    writeln!(
        out,
        "{:<39}{optimized}/{optimized} optimized files",
        "SHA-256 verified"
    )?;
    writeln!(out, "{:<39}{}", "File blocks reclaimed", bytes(reclaimed))?;
    for volume in &report.volumes {
        if let Some(delta) = volume.free_delta {
            writeln!(
                out,
                "{:<39}{delta:+} B on {}",
                "Volume free change (OS-asynchronous)", volume.mount
            )?;
        } else {
            writeln!(
                out,
                "Volume free space delta unavailable on {}",
                volume.mount
            )?;
        }
        if let Some(names) = &volume.local_snapshots {
            if !names.is_empty() {
                writeln!(
                    out,
                    "  {} local snapshots can pin blocks until macOS thins them.",
                    names.len()
                )?;
            }
        }
        if let Some(error) = &volume.snapshot_status_error {
            writeln!(out, "  Snapshot status unknown ({error})")?;
        }
    }
    for file in &report.files {
        if verbose
            || file.status == "failed"
            || file.reason.as_deref() == Some("ConcurrentWrite")
            || file.reason.as_deref() == Some("OpenByAnotherProcess")
        {
            writeln!(
                out,
                "  {} {} {}",
                file.status,
                file.path,
                file.reason.as_deref().unwrap_or("")
            )?;
        }
    }
    Ok(())
}

pub struct Progress {
    total: usize,
    visible: bool,
    started: Instant,
    state: Mutex<ProgressState>,
}

struct ProgressState {
    processed: usize,
    input: u64,
    reclaimed: u64,
    last_frame: Instant,
}

impl Progress {
    pub fn new(total: usize, quiet: bool) -> Self {
        let now = Instant::now();
        let progress = Self {
            total,
            visible: !quiet && total > 0 && io::stderr().is_terminal(),
            started: now,
            state: Mutex::new(ProgressState {
                processed: 0,
                input: 0,
                reclaimed: 0,
                last_frame: now,
            }),
        };
        if progress.visible {
            progress.render(&progress.state.lock().unwrap());
        }
        progress
    }

    pub fn update(&self, entry: &apply::Entry) {
        if !self.visible {
            return;
        }
        let mut state = self.state.lock().unwrap();
        state.processed += 1;
        state.input += entry.bytes_read;
        state.reclaimed += entry.physical_reclaimed;
        if state.processed < self.total && state.last_frame.elapsed() < Duration::from_millis(80) {
            return;
        }
        state.last_frame = Instant::now();
        self.render(&state);
    }

    fn render(&self, state: &ProgressState) {
        let width = 16;
        let done = state.processed.min(self.total) * width / self.total;
        let rate = state.input as f64 / self.started.elapsed().as_secs_f64().max(0.001) / 1048576.;
        let mut out = io::stderr().lock();
        let _ = write!(
            out,
            "\rApplying [{}{}] {:>count_width$}/{}  {rate:>7.1} MiB/s  {:>10} saved",
            "=".repeat(done),
            " ".repeat(width - done),
            state.processed,
            self.total,
            bytes(state.reclaimed),
            count_width = self.total.to_string().len()
        );
        let _ = out.flush();
    }

    pub fn finish(&self) {
        if self.visible {
            eprintln!();
        }
    }
}
