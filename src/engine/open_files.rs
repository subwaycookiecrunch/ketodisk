use crate::apfs::{self, OpenElsewhere, Stat};
use std::collections::HashSet;
use std::io;
use std::sync::Mutex;
use std::time::{Duration, Instant};

type Vnodes = HashSet<(u64, u64)>;
const MAX_AGE: Duration = Duration::from_millis(250);

pub(super) struct OpenFiles {
    current: Mutex<Option<Snapshot>>,
}

struct Snapshot {
    started: Instant,
    vnodes: Vnodes,
    complete: bool,
}

impl OpenFiles {
    pub fn new() -> Self {
        Self {
            current: Mutex::new(None),
        }
    }

    pub fn check(&self, path: &std::path::Path, stat: Stat) -> io::Result<OpenElsewhere> {
        let mut current = self.current.lock().unwrap();
        if current
            .as_ref()
            .is_none_or(|snapshot| snapshot.started.elapsed() >= MAX_AGE)
        {
            *current = Some(super::profile::PROCESS_SNAPSHOT.measure(collect)?);
        }
        let snapshot = current.as_ref().unwrap();
        if snapshot.vnodes.contains(&(stat.dev, stat.ino)) {
            return Ok(OpenElsewhere::OpenByAnotherProcess);
        }
        if snapshot.complete && snapshot.started.elapsed() < MAX_AGE {
            return Ok(OpenElsewhere::Clear);
        }
        drop(current);
        super::profile::PROCESS_LOOKUP.measure(|| apfs::open_elsewhere(path))
    }
}

fn collect() -> io::Result<Snapshot> {
    const SHARDS: u32 = 8;
    let started = Instant::now();
    std::thread::scope(|scope| {
        let workers: Vec<_> = (0..SHARDS)
            .map(|shard| scope.spawn(move || apfs::open_vnodes(shard, SHARDS)))
            .collect();
        let mut vnodes = Vnodes::new();
        let mut complete = true;
        for worker in workers {
            match worker
                .join()
                .map_err(|_| io::Error::other("vnode snapshot worker failed"))??
            {
                Some(shard) => vnodes.extend(shard),
                None => complete = false,
            }
        }
        Ok(Snapshot {
            started,
            vnodes,
            complete,
        })
    })
}
