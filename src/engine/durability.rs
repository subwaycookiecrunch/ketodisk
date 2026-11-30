use std::collections::HashMap;
use std::fs::File;
use std::io;
use std::os::fd::AsRawFd;
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

pub(crate) fn sync(file: &File) -> io::Result<()> {
    // SAFETY: fsync only borrows this live descriptor.
    if unsafe { libc::fsync(file.as_raw_fd()) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[derive(Default)]
pub(super) struct Durability {
    volumes: Mutex<HashMap<u64, Arc<Volume>>>,
}

#[derive(Default)]
struct Volume {
    queued: Mutex<Option<Arc<Barrier>>>,
    flushing: Mutex<()>,
}

#[derive(Default)]
struct Barrier {
    result: Mutex<Option<Result<(), i32>>>,
    complete: Condvar,
}

impl Durability {
    pub fn flush(&self, device: u64, file: &File) -> io::Result<()> {
        let volume = self
            .volumes
            .lock()
            .unwrap()
            .entry(device)
            .or_default()
            .clone();
        let (batch, leader) = {
            let mut queued = volume.queued.lock().unwrap();
            let leader = queued.is_none();
            (queued.get_or_insert_with(Default::default).clone(), leader)
        };
        if leader {
            // Each participant completed its own fsync before joining. On macOS
            // sync_all requests an F_FULLFSYNC drive-cache flush. Seal membership
            // before issuing it so later writes wait for their own barrier.
            std::thread::sleep(Duration::from_millis(1));
            let _serial = volume.flushing.lock().unwrap();
            volume.queued.lock().unwrap().take();
            let result = super::profile::FULL_BARRIER
                .measure(|| file.sync_all())
                .map_err(|err| err.raw_os_error().unwrap_or(libc::EIO));
            *batch.result.lock().unwrap() = Some(result);
            batch.complete.notify_all();
        }
        let pending = batch.result.lock().unwrap();
        let finished = batch
            .complete
            .wait_while(pending, |value| value.is_none())
            .unwrap();
        finished.unwrap().map_err(io::Error::from_raw_os_error)
    }
}
