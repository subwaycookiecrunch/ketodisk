mod terminal;

use crate::apfs::{self, safety, snapshots};
use crate::{bench, engine, scanner};
use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering::Relaxed;
use terminal::Terminal;

const QUICK_FOLDERS: [&str; 5] = ["Downloads", "Documents", "Desktop", "Projects", "Developer"];
const MAIN_MENU: [&str; 5] = [
    "Quick Scan (Downloads, Documents, Desktop, Projects)",
    "Pick a folder (tip: drag any folder from Finder here)",
    "Run 5-second Demo & Safety Test",
    "Health Check & Cleanup",
    "Quit",
];
const NEXT_SCAN: [&str; 2] = ["Scan another folder", "Quit"];
const TIME_MACHINE: &str = "Note: macOS Time Machine snapshots are active, so Finder may update your free space later when macOS clears old snapshots.";

pub fn run() -> io::Result<()> {
    let mut ui = Terminal::open()?;
    apfs::init_io_policy()?;
    let home = std::env::var_os("HOME")
        .filter(|home| !home.is_empty())
        .map(PathBuf::from);
    loop {
        ui.line("")?;
        ui.title(concat!(
            "ketodisk v",
            env!("CARGO_PKG_VERSION"),
            " — Put your SSD on keto (0 files deleted)"
        ))?;
        ui.line("Reclaim wasted Mac storage while keeping every file 100% identical.")?;
        let again = match ui.menu(&MAIN_MENU)? {
            Some(choice @ 0..=1) => {
                let mut folders = if choice == 0 {
                    home.as_deref().map_or_else(Vec::new, quick_folders)
                } else {
                    Vec::new()
                };
                if folders.is_empty() {
                    if choice == 0 {
                        ui.line("No common folders were found. Choose a folder to scan.")?;
                    }
                    let Some(folder) = pick_folder(&mut ui, home.as_deref())? else {
                        break;
                    };
                    folders.push(folder);
                }
                while scan_folder(&mut ui, &folders)? {
                    let Some(folder) = pick_folder(&mut ui, home.as_deref())? else {
                        break;
                    };
                    folders = vec![folder];
                }
                false
            }
            Some(2) => demo(&mut ui)?,
            Some(3) => health(&mut ui)?,
            _ => break,
        };
        if !again {
            break;
        }
    }
    ui.line("Done. Thanks for using ketodisk.")
}

fn quick_folders(home: &Path) -> Vec<PathBuf> {
    QUICK_FOLDERS
        .iter()
        .map(|name| home.join(name))
        .filter(|path| {
            apfs::stat(path).is_ok_and(|stat| safety::file_type(stat) == u32::from(libc::S_IFDIR))
        })
        .collect()
}

fn finder_path(input: &str, home: Option<&Path>) -> Result<PathBuf, &'static str> {
    let input = input.trim_start();
    let trimmed = input.trim_end();
    let slashes = trimmed.bytes().rev().take_while(|&ch| ch == b'\\').count();
    let text = match input[trimmed.len()..].chars().next() {
        Some(escaped) if slashes % 2 == 1 => &input[..trimmed.len() + escaped.len_utf8()],
        _ => trimmed,
    };
    let decoded = if let Some(quoted) = text.strip_prefix('\'') {
        quoted
            .strip_suffix('\'')
            .ok_or("Close the single quote and try again.")?
            .to_owned()
    } else {
        let (text, double_quoted) = if let Some(quoted) = text.strip_prefix('"') {
            (
                quoted
                    .strip_suffix('"')
                    .ok_or("Close the double quote and try again.")?,
                true,
            )
        } else {
            (text, false)
        };
        let mut chars = text.chars();
        let mut decoded = String::new();
        while let Some(ch) = chars.next() {
            if ch == '\\' {
                let next = chars
                    .next()
                    .ok_or("The path ends with an unfinished escape.")?;
                if double_quoted && !matches!(next, '"' | '\\' | '$' | '`') {
                    decoded.push(ch);
                }
                decoded.push(next);
            } else {
                decoded.push(ch);
            }
        }
        decoded
    };
    if decoded.is_empty() || decoded.contains('\0') {
        return Err("Enter a folder path.");
    }
    if decoded == "~" || decoded.starts_with("~/") {
        let home = home.ok_or("Your home folder could not be found. Enter the full path.")?;
        return Ok(home.join(decoded.trim_start_matches('~').trim_start_matches('/')));
    }
    Ok(PathBuf::from(decoded))
}

fn pick_folder(ui: &mut Terminal, home: Option<&Path>) -> io::Result<Option<PathBuf>> {
    loop {
        let Some(input) = ui.folder_input()? else {
            return Ok(None);
        };
        let folder = std::str::from_utf8(&input)
            .map_err(|_| "That path could not be read. Drag the folder in again.")
            .and_then(|input| finder_path(input, home))
            .and_then(|path| check_folder(&path));
        match folder {
            Ok(folder) => return Ok(Some(folder)),
            Err(message) => ui.line(message)?,
        }
    }
}

fn check_folder(path: &Path) -> Result<PathBuf, &'static str> {
    let path = scanner::checked_path(path).map_err(|_| "Enter a direct path to the folder.")?;
    if path == Path::new("/")
        || safety::lexical_skip(
            &path,
            scanner::Options::default(),
            safety::is_volume_path(&path),
        )
        .is_some()
    {
        return Err("That folder is protected or hidden. Choose a regular folder.");
    }
    let (_, stat, _) = scanner::inspect(&path).map_err(|error| match error.kind() {
        io::ErrorKind::NotFound => "That folder could not be found. Try another path.",
        _ if error.raw_os_error() == Some(libc::ENOTSUP) => "Choose a folder on a Mac APFS drive.",
        _ => "That folder could not be opened. Try a regular folder you can access.",
    })?;
    if stat.is_dataless {
        return Err("Download that cloud folder to your Mac first, or choose another folder.");
    }
    if safety::file_type(stat) != u32::from(libc::S_IFDIR) {
        return Err("Choose a folder instead of a file.");
    }
    if !apfs::directory_access(&path, false).unwrap_or(false) {
        return Err("Mac permissions prevent access to that folder. Choose another folder.");
    }
    Ok(path)
}

fn scan_folder(ui: &mut Terminal, folders: &[PathBuf]) -> io::Result<bool> {
    let options = scanner::Options::default();
    let (result, cancelled) = ui.work("Scanning files without changing them…", |cancelled| {
        let scan = scanner::scan_with_cancel(folders, options, cancelled)?;
        if cancelled.load(Relaxed) {
            return Err(io::ErrorKind::Interrupted.into());
        }
        let plan = engine::plan(&scan, engine::Options::default());
        Ok((scan, plan))
    })?;
    if cancelled {
        return Ok(false);
    }
    let (scan, plan) = match result {
        Ok(result) => result,
        Err(error) => {
            ui.line(&format!("The scan could not finish. {error}"))?;
            return Ok(ui.menu(&NEXT_SCAN)? == Some(0));
        }
    };
    let preview = super::preview(&scan, &plan);
    ui.line("")?;
    ui.title("Scan results — preview only")?;
    for (label, strategies) in [
        (
            "Duplicate copies (shared safely)",
            &["Exact clone", "Exact clone + LZFSE"][..],
        ),
        (
            "Almost-identical files (shared pages)",
            &["Near-duplicate clone"][..],
        ),
        ("Native macOS shrink-wrap (invisible)", &["LZFSE"][..]),
    ] {
        let savings = strategies
            .iter()
            .map(|strategy| preview.groups[strategy].estimated_physical_savings)
            .sum();
        ui.line(&format!("{label}  {}", space(savings)))?;
    }
    let estimated = preview.combined.estimated_physical_savings;
    ui.line(&format!(
        "Estimated space you can free: {}",
        space(estimated)
    ))?;
    ui.line("Files to be deleted: 0")?;
    ui.line(&format!(
        "Files skipped for safety: {}",
        scan.skipped.len() + plan.issues.len()
    ))?;
    if preview.snapshots.iter().any(|volume| {
        volume
            .local_snapshots
            .as_ref()
            .is_some_and(|names| !names.is_empty())
    }) {
        ui.line(TIME_MACHINE)?;
    }
    if estimated == 0 {
        if scan.candidates.is_empty() && !scan.skipped.is_empty() {
            ui.line("No files were eligible for shrinking.")?;
        } else {
            ui.line("Your folder is already lean — nothing needs shrinking.")?;
        }
        return Ok(ui.menu(&NEXT_SCAN)? == Some(0));
    }

    loop {
        match ui.menu(&[
            "Shrink these files now (safe & verified)",
            "See why files were skipped",
            "Scan another folder",
            "Quit",
        ])? {
            Some(0) => return apply(ui, &scan, &plan, options.min_age, preview.combined.files),
            Some(1) => {
                ui.title("Why files were skipped")?;
                if preview.skipped.is_empty() {
                    ui.line("No files were skipped.")?;
                }
                let mut reasons = BTreeMap::new();
                for (code, count) in &preview.skipped {
                    *reasons.entry(reason(code)).or_insert(0) += count;
                }
                show_reasons(ui, &reasons)?;
            }
            Some(2) => return Ok(true),
            _ => return Ok(false),
        }
    }
}

fn apply(
    ui: &mut Terminal,
    scan: &scanner::Scan,
    plan: &engine::Plan,
    min_age: std::time::Duration,
    total: usize,
) -> io::Result<bool> {
    let checked = AtomicUsize::new(0);
    let mut displayed = 0;
    ui.line(&format!("Files checked: 0 / {total}"))?;
    let (result, cancelled) = ui.work_with_progress(
        "Shrinking and verifying every replacement…",
        |cancelled| {
            engine::apply::execute_with_cancel(scan, plan, min_age, 0, cancelled, |entry| {
                if entry.reason.as_deref() != Some("Cancelled") {
                    checked.fetch_add(1, Relaxed);
                }
            })
        },
        |ui| {
            let current = checked.load(Relaxed);
            if current != displayed {
                ui.line(&format!("Files checked: {current} / {total}"))?;
                displayed = current;
            }
            Ok(())
        },
    )?;
    match result {
        Ok(report) => {
            let mut verified = 0;
            let mut reclaimed = 0;
            let mut reasons = BTreeMap::new();
            for entry in &report.files {
                if entry.status == "optimized" {
                    verified += 1;
                    reclaimed += entry.physical_reclaimed;
                } else {
                    let code = entry
                        .reason
                        .as_deref()
                        .unwrap_or_default()
                        .split(" (")
                        .next()
                        .unwrap_or_default();
                    *reasons.entry(reason(code)).or_insert(0) += 1;
                }
            }
            ui.line("")?;
            ui.title("Verified results")?;
            ui.line(&format!(
                "Physical space reclaimed: {} ({reclaimed} bytes)",
                space(reclaimed)
            ))?;
            ui.line(&format!(
                "{verified} / {verified} files verified bit-for-bit identical"
            ))?;
            ui.line("0 files deleted")?;
            ui.line(&format!(
                "Skipped or stopped: {}",
                report.files.len() - verified
            ))?;
            show_reasons(ui, &reasons)?;
        }
        Err(error) => ui.line(&format!("Shrinking could not finish. {error}"))?,
    }
    if cancelled {
        return Ok(false);
    }
    Ok(ui.menu(&NEXT_SCAN)? == Some(0))
}

fn demo(ui: &mut Terminal) -> io::Result<bool> {
    let (result, cancelled) = ui.work("Testing on temporary sample files…", bench::demo)?;
    if cancelled {
        return Ok(false);
    }
    match result {
        Ok(summary) => ui.line(&format!(
            "Tested {} sample files, reclaimed {:.2} MiB, 100% verified identical, 0 files deleted.",
            summary.verified, summary.reclaimed as f64 / 1_048_576.
        ))?,
        Err(error) => ui.line(&format!("The sample test could not finish. {error}"))?,
    }
    Ok(ui.menu(&["Back to main menu", "Quit"])? == Some(0))
}

fn health(ui: &mut Terminal) -> io::Result<bool> {
    let folder = std::env::current_dir()?;
    let (result, cancelled) =
        ui.work("Checking the current folder and its drive…", |cancelled| {
            let (path, _, volume) = scanner::inspect(&folder)?;
            let snapshots = snapshots::local_time_machine_snapshots(&volume);
            let leftovers = check_folder(&path)
                .map_err(io::Error::other)
                .and_then(|path| engine::recovery::count_temps(&path, cancelled));
            Ok((snapshots, leftovers))
        })?;
    if cancelled {
        return Ok(false);
    }
    ui.title("Health check")?;
    ui.line(&format!("Folder checked: {}", folder.display()))?;
    match result {
        Ok((snapshots, leftovers)) => {
            ui.line("Mac APFS drive: ready")?;
            match snapshots {
                snapshots::Status::None => ui.line("No local Time Machine snapshots found.")?,
                snapshots::Status::Present(_) => ui.line(TIME_MACHINE)?,
                snapshots::Status::Unknown(_) => {
                    ui.line("Could not check for local Time Machine snapshots.")?
                }
            }
            match leftovers {
                Ok(0) => ui.line("No leftover temporary files found in accessible folders.")?,
                Ok(count) => {
                    ui.line(&format!(
                        "Found {count} possible leftovers from interrupted runs."
                    ))?;
                    match ui.confirm()? {
                        None => return Ok(false),
                        Some(false) => {}
                        Some(true) => {
                            let (result, cancelled) =
                                ui.work("Checking leftovers before cleanup…", |cancelled| {
                                    engine::recovery::clean_temps_with_cancel(&folder, cancelled)
                                })?;
                            match result {
                                Ok(cleanup) => {
                                    ui.line(&format!(
                                        "Cleaned {} verified temporary files.",
                                        cleanup.removed
                                    ))?;
                                    if !cleanup.retained.is_empty() {
                                        ui.line(&format!("Left {} in place because they could not safely be cleared.", cleanup.retained.len()))?;
                                    }
                                }
                                Err(error) => {
                                    ui.line(&format!("Cleanup could not finish. {error}"))?
                                }
                            }
                            if cancelled {
                                return Ok(false);
                            }
                        }
                    }
                }
                Err(error) => ui.line(&format!("Could not check for leftovers here. {error}"))?,
            }
        }
        Err(error) if error.raw_os_error() == Some(libc::ENOTSUP) => {
            ui.line("Mac APFS drive: unavailable for this folder.")?;
        }
        Err(error) => ui.line(&format!("Could not check this folder. {error}"))?,
    }
    Ok(ui.menu(&["Back to main menu", "Quit"])? == Some(0))
}

fn reason(code: &str) -> &'static str {
    match code {
        "OpenByAnotherProcess" => "Currently open in another app",
        "ConcurrentWrite" => "Changed during the run",
        "Cancelled" => "Stopped at your request",
        "canonical_compression_unavailable" => "The shared copy could not be prepared",
        "already_cloned" => "Already sharing storage",
        "hidden" => "Hidden files or folders",
        "recent" => "Changed in the last five minutes",
        "incompressible" => "Shrinking would save too little space",
        "fingerprint_error" | "allocation_unavailable" | "metadata_error" => {
            "Could not verify the file"
        }
        "permission_denied" => "Mac permissions prevent access",
        "empty" | "below_minimum_size" => "Empty or too small",
        "system_path" | "bundle" | "time_machine" => "Protected system, app or backup locations",
        "hard_link" | "symlink" => "Links to other files or folders",
        "immutable_or_append_only" => "Locked or append-only files",
        "dataless" => "Stored in the cloud, with no local copy",
        "sqlite_active" => "Database with recent or active changes",
        "mount_not_explicit" | "cross_volume" | "non_apfs" => "On a different or unsupported drive",
        "temporary" | "ketodisk_temporary" => "Temporary files from ketodisk",
        "sparse" => "Already uses sparse storage",
        _ => "Could not safely process the file",
    }
}

fn show_reasons(ui: &mut Terminal, reasons: &BTreeMap<&str, usize>) -> io::Result<()> {
    for (label, count) in reasons {
        ui.line(&format!("{count}  {label}"))?;
    }
    Ok(())
}

fn space(bytes: u64) -> String {
    for (unit, size) in [
        ("TB", 1_000_000_000_000),
        ("GB", 1_000_000_000),
        ("MB", 1_000_000),
        ("KB", 1_000),
    ] {
        if bytes >= size {
            let value = format!("{:.1}", bytes as f64 / size as f64);
            return format!("{} {unit}", value.trim_end_matches(".0"));
        }
    }
    format!("{bytes} B")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn finder_paths_accept_quotes_escapes_and_tilde() {
        let home = Some(Path::new("/Users/a"));
        for (input, expected) in [
            (r"~/My\ Folder", "/Users/a/My Folder"),
            ("'/Users/a/My Folder'", "/Users/a/My Folder"),
            (r#""/Users/a/My Folder""#, "/Users/a/My Folder"),
            ("  /Users/a/My Folder  ", "/Users/a/My Folder"),
            (
                r"  /Users/a/Old\ Photos\ \(2019\)  ",
                "/Users/a/Old Photos (2019)",
            ),
            (r"/Users/a/Ends\  ", "/Users/a/Ends "),
            (r"/Users/a/Bob\'s\ \$folder", "/Users/a/Bob's $folder"),
        ] {
            assert_eq!(
                finder_path(input, home).unwrap(),
                Path::new(expected),
                "{input}"
            );
        }
        assert!(finder_path("", home).is_err());
        assert!(finder_path("'/Users/a/My Folder", home).is_err());
        assert!(finder_path("~", None).is_err());
    }

    #[test]
    fn quick_scan_discovers_existing_folders_in_menu_order() {
        apfs::init_io_policy().unwrap();
        let fixture = tempfile::tempdir().unwrap();
        let home = fixture.path().canonicalize().unwrap();
        assert!(quick_folders(&home).is_empty());
        fs::create_dir(home.join("Developer")).unwrap();
        fs::create_dir(home.join("Downloads")).unwrap();
        fs::write(home.join("Documents"), b"regular file").unwrap();
        fs::create_dir(home.join("Unrelated")).unwrap();
        assert_eq!(
            quick_folders(&home),
            [home.join("Downloads"), home.join("Developer")]
        );
    }
}
