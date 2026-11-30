use std::path::Path;
use std::process::Command;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Status {
    None,
    Present(Vec<String>),
    Unknown(String),
}

pub fn local_time_machine_snapshots(mount: &Path) -> Status {
    let output = Command::new("/usr/bin/tmutil")
        .arg("listlocalsnapshots")
        .arg(mount)
        .env("LC_ALL", "C")
        .output();
    match output {
        Err(error) => Status::Unknown(error.to_string()),
        Ok(output) if !output.status.success() => {
            let diagnostic = String::from_utf8_lossy(&output.stderr);
            Status::Unknown(format!("tmutil {} {}", output.status, diagnostic.trim()))
        }
        Ok(output) => parse(&String::from_utf8_lossy(&output.stdout)),
    }
}

fn parse(output: &str) -> Status {
    let mut lines = output
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty());
    if !lines
        .next()
        .is_some_and(|header| header.starts_with("Snapshots for "))
    {
        return Status::Unknown("unrecognized tmutil output".into());
    }
    let names = lines
        .filter(|line| line.starts_with("com.apple.TimeMachine."))
        .map(str::to_owned)
        .collect::<Vec<_>>();
    if names.is_empty() {
        Status::None
    } else {
        Status::Present(names)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_output_distinguishes_present_none_and_unknown() {
        let name = "com.apple.TimeMachine.2026-11-29-190000.local";
        assert_eq!(
            parse(&format!("Snapshots for disk /:\n{name}\n")),
            Status::Present(vec![name.into()])
        );
        assert_eq!(
            parse("Snapshots for disk /:\ncom.apple.os.update-name\n"),
            Status::None
        );
        assert!(matches!(parse("unexpected"), Status::Unknown(_)));
    }
}
