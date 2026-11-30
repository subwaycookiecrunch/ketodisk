use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::time::Instant;

static ENABLED: AtomicBool = AtomicBool::new(false);

pub(crate) struct Counter {
    calls: AtomicU64,
    nanos: AtomicU64,
}

impl Counter {
    const fn new() -> Self {
        Self {
            calls: AtomicU64::new(0),
            nanos: AtomicU64::new(0),
        }
    }

    pub(crate) fn measure<T>(&self, run: impl FnOnce() -> T) -> T {
        let enabled = ENABLED.load(Relaxed);
        let start = enabled.then(Instant::now);
        let result = run();
        if let Some(start) = start {
            self.calls.fetch_add(1, Relaxed);
            self.nanos
                .fetch_add(start.elapsed().as_nanos() as u64, Relaxed);
        }
        result
    }
}

pub(crate) static PROCESS_LOOKUP: Counter = Counter::new();
pub(crate) static PROCESS_SNAPSHOT: Counter = Counter::new();
pub(crate) static JOURNAL_SYNC: Counter = Counter::new();
pub(crate) static DIRECTORY_SYNC: Counter = Counter::new();
pub(crate) static STAGE_SYNC: Counter = Counter::new();
pub(crate) static COMPRESSION: Counter = Counter::new();
pub(crate) static FULL_BARRIER: Counter = Counter::new();

pub fn enable() {
    ENABLED.store(true, Relaxed);
}

pub(crate) fn enabled() -> bool {
    ENABLED.load(Relaxed)
}

pub fn print(out: &mut impl std::io::Write) -> std::io::Result<()> {
    if !ENABLED.load(Relaxed) {
        return Ok(());
    }
    for (name, counter) in [
        ("proc_listpidspath", &PROCESS_LOOKUP),
        ("vnode snapshot", &PROCESS_SNAPSHOT),
        ("journal fsync", &JOURNAL_SYNC),
        ("directory fsync", &DIRECTORY_SYNC),
        ("stage fsync", &STAGE_SYNC),
        ("native compression", &COMPRESSION),
        ("drive barrier", &FULL_BARRIER),
    ] {
        let calls = counter.calls.swap(0, Relaxed);
        let millis = counter.nanos.swap(0, Relaxed) as f64 / 1_000_000.;
        writeln!(
            out,
            "{name:<20} {calls:>5} calls  {millis:>9.3} ms total  {:>7.3} ms/call",
            millis / calls.max(1) as f64
        )?;
    }
    Ok(())
}
