use std::io::{self, Write};
use std::mem::MaybeUninit;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::thread;

static INTERRUPTED: AtomicBool = AtomicBool::new(false);

extern "C" fn interrupt(_: libc::c_int) {
    INTERRUPTED.store(true, Relaxed);
}

#[derive(PartialEq, Eq)]
enum Key {
    Byte(u8),
    Enter,
    Up,
    Down,
    Cancel,
    Idle,
}

impl Key {
    fn quits(&self) -> bool {
        matches!(self, Self::Cancel | Self::Byte(b'q' | b'Q'))
    }
}

pub(super) struct Terminal {
    out: io::Stdout,
    original: libc::termios,
    previous_interrupt: libc::sigaction,
    ansi: bool,
    color: bool,
}

impl Terminal {
    pub(super) fn open() -> io::Result<Self> {
        let mut original = MaybeUninit::uninit();
        // SAFETY: stdin is a terminal and tcgetattr initializes the output on success.
        check(unsafe { libc::tcgetattr(libc::STDIN_FILENO, original.as_mut_ptr()) })?;
        let original = unsafe { original.assume_init() };
        // SAFETY: Zero is the initial empty action. Install a handler with an empty mask.
        let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
        action.sa_sigaction = interrupt as *const () as libc::sighandler_t;
        let mut previous_interrupt = MaybeUninit::uninit();
        INTERRUPTED.store(false, Relaxed);
        // SAFETY: The handler only sets an atomic, and both action pointers live through the call.
        check(unsafe { libc::sigaction(libc::SIGINT, &action, previous_interrupt.as_mut_ptr()) })?;
        let ansi = std::env::var_os("TERM").is_none_or(|term| term != "dumb");
        let terminal = Self {
            out: io::stdout(),
            original,
            // SAFETY: sigaction succeeded and initialized the previous action.
            previous_interrupt: unsafe { previous_interrupt.assume_init() },
            ansi,
            color: ansi && std::env::var_os("NO_COLOR").is_none(),
        };
        let mut settings = terminal.original;
        settings.c_lflag &= !(libc::ICANON | libc::ECHO);
        settings.c_cc[libc::VMIN] = 1;
        settings.c_cc[libc::VTIME] = 0;
        // SAFETY: settings is initialized from this terminal; Drop restores the original.
        check(unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &settings) })?;
        Ok(terminal)
    }

    fn size() -> (usize, usize) {
        let mut size = MaybeUninit::<libc::winsize>::uninit();
        // SAFETY: ioctl writes a winsize through the live pointer on success.
        if unsafe { libc::ioctl(libc::STDOUT_FILENO, libc::TIOCGWINSZ, size.as_mut_ptr()) } != 0 {
            return (80, 24);
        }
        // SAFETY: ioctl initialized the structure.
        let size = unsafe { size.assume_init() };
        let width = if size.ws_col == 0 {
            80
        } else {
            size.ws_col.into()
        };
        let height = if size.ws_row == 0 {
            24
        } else {
            size.ws_row.into()
        };
        (width, height)
    }

    pub(super) fn title(&mut self, text: &str) -> io::Result<()> {
        if self.color {
            write!(self.out, "\x1b[1;32m")?;
        }
        self.line(text)?;
        if self.color {
            write!(self.out, "\x1b[0m")?;
        }
        self.out.flush()
    }

    pub(super) fn line(&mut self, text: &str) -> io::Result<()> {
        for line in wrap(text, Self::size().0) {
            writeln!(self.out, "{line}")?;
        }
        Ok(())
    }

    pub(super) fn menu(&mut self, choices: &[&str]) -> io::Result<Option<usize>> {
        self.line("Use ↑/↓ or a number, then press Enter. Esc / q quits.")?;
        let mut selected = 0;
        let mut previous_rows = 0;
        let mut previous_width = 0;
        loop {
            let (width, height) = Self::size();
            if self.ansi && width == previous_width && previous_rows > 0 && previous_rows < height {
                write!(self.out, "\x1b[{previous_rows}A\r\x1b[J")?;
            }
            previous_rows = 0;
            previous_width = width;
            for (index, choice) in choices.iter().enumerate() {
                let marker = if index == selected { '>' } else { ' ' };
                let lines = wrap(
                    &format!("{}. {choice}", index + 1),
                    width.saturating_sub(2).max(1),
                );
                previous_rows += lines.len();
                for (row, line) in lines.iter().enumerate() {
                    let prefix = if row == 0 { marker } else { ' ' };
                    writeln!(self.out, "{prefix} {line}")?;
                }
            }
            self.out.flush()?;
            loop {
                match key(-1)? {
                    Key::Up => selected = (selected + choices.len() - 1) % choices.len(),
                    Key::Down => selected = (selected + 1) % choices.len(),
                    Key::Enter => return Ok(Some(selected)),
                    Key::Byte(n @ b'1'..=b'9') if usize::from(n - b'1') < choices.len() => {
                        selected = usize::from(n - b'1');
                    }
                    key if key.quits() => return Ok(None),
                    _ => continue,
                }
                break;
            }
        }
    }

    pub(super) fn folder_input(&mut self) -> io::Result<Option<Vec<u8>>> {
        self.line("Drag a folder from Finder here, or type its path. Press Enter.")?;
        self.line("Press Esc to quit, or type q and press Enter.")?;
        let mut input = Vec::new();
        write!(self.out, "> ")?;
        self.out.flush()?;
        loop {
            match key(-1)? {
                Key::Cancel => {
                    writeln!(self.out)?;
                    return Ok(None);
                }
                Key::Enter => {
                    writeln!(self.out)?;
                    return if matches!(input.as_slice(), b"q" | b"Q") {
                        Ok(None)
                    } else {
                        Ok(Some(input))
                    };
                }
                Key::Byte(8 | 127) => {
                    if let Some(start) = input.iter().rposition(|byte| byte & 0xc0 != 0x80) {
                        input.truncate(start);
                    }
                }
                Key::Byte(21) => input.clear(),
                Key::Byte(byte) if byte >= b' ' => {
                    input.push(byte);
                    if !self.ansi {
                        self.out.write_all(&[byte])?;
                    }
                }
                _ => continue,
            }
            if self.ansi {
                let width = Self::size().0.saturating_sub(3);
                let text = String::from_utf8_lossy(&input);
                let tail: String = text
                    .chars()
                    .skip(text.chars().count().saturating_sub(width))
                    .collect();
                write!(self.out, "\r\x1b[K> {tail}")?;
            }
            self.out.flush()?;
        }
    }

    pub(super) fn confirm(&mut self) -> io::Result<Option<bool>> {
        self.line("Check and clean verified temporary files? [Y/n]")?;
        self.out.flush()?;
        loop {
            match key(-1)? {
                Key::Enter | Key::Byte(b'y' | b'Y') => return Ok(Some(true)),
                Key::Byte(b'n' | b'N') => return Ok(Some(false)),
                key if key.quits() => return Ok(None),
                _ => {}
            }
        }
    }

    pub(super) fn work<T: Send>(
        &mut self,
        message: &str,
        run: impl FnOnce(&AtomicBool) -> io::Result<T> + Send,
    ) -> io::Result<(io::Result<T>, bool)> {
        self.work_with_progress(message, run, |_| Ok(()))
    }

    pub(super) fn work_with_progress<T: Send>(
        &mut self,
        message: &str,
        run: impl FnOnce(&AtomicBool) -> io::Result<T> + Send,
        mut show_progress: impl FnMut(&mut Self) -> io::Result<()>,
    ) -> io::Result<(io::Result<T>, bool)> {
        self.line(message)?;
        self.line("Press Esc, q or Ctrl+C to stop.")?;
        self.out.flush()?;
        let cancelled = AtomicBool::new(false);
        thread::scope(|scope| {
            let worker = scope.spawn(|| run(&cancelled));
            let input = (|| -> io::Result<()> {
                while !worker.is_finished() {
                    if key(75)?.quits() {
                        cancelled.store(true, Relaxed);
                        self.line("Stopping safely. Waiting for current work to finish…")?;
                        self.out.flush()?;
                        break;
                    }
                    show_progress(self)?;
                }
                Ok(())
            })();
            if input.is_err() {
                cancelled.store(true, Relaxed);
            }
            let result = worker
                .join()
                .map_err(|_| io::Error::other("background work stopped unexpectedly"))?;
            input?;
            if !cancelled.load(Relaxed) {
                show_progress(self)?;
            }
            Ok((result, cancelled.load(Relaxed)))
        })
    }
}

impl Drop for Terminal {
    fn drop(&mut self) {
        // SAFETY: Restore the terminal settings and signal action saved at startup.
        unsafe {
            libc::tcsetattr(libc::STDIN_FILENO, libc::TCSAFLUSH, &self.original);
            libc::sigaction(libc::SIGINT, &self.previous_interrupt, std::ptr::null_mut());
        }
    }
}

fn read_byte(timeout: libc::c_int) -> io::Result<Key> {
    loop {
        if INTERRUPTED.swap(false, Relaxed) {
            return Ok(Key::Cancel);
        }
        let mut fd = libc::pollfd {
            fd: libc::STDIN_FILENO,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: poll borrows one initialized descriptor.
        let wait = if timeout < 0 { 100 } else { timeout };
        let ready = unsafe { libc::poll(&mut fd, 1, wait) };
        if ready == 0 {
            if timeout < 0 {
                continue;
            }
            return Ok(Key::Idle);
        }
        if ready < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
        let mut byte = 0u8;
        // SAFETY: read writes at most one byte into the live buffer.
        match unsafe { libc::read(libc::STDIN_FILENO, (&mut byte as *mut u8).cast(), 1) } {
            0 => return Ok(Key::Cancel),
            1 => return Ok(Key::Byte(byte)),
            _ => {
                let error = io::Error::last_os_error();
                if error.kind() != io::ErrorKind::Interrupted {
                    return Err(error);
                }
            }
        }
    }
}

fn key(timeout: libc::c_int) -> io::Result<Key> {
    Ok(match read_byte(timeout)? {
        Key::Byte(b'\r' | b'\n') => Key::Enter,
        Key::Byte(3 | 4) => Key::Cancel,
        Key::Byte(27) => {
            if !matches!(read_byte(40)?, Key::Byte(b'[' | b'O')) {
                return Ok(Key::Cancel);
            }
            match read_byte(40)? {
                Key::Byte(b'A') => Key::Up,
                Key::Byte(b'B') => Key::Down,
                Key::Byte(0x20..=0x3f) => {
                    // Consume the rest of a CSI sequence, including bracketed paste markers.
                    for _ in 0..16 {
                        match read_byte(40)? {
                            Key::Byte(0x20..=0x3f) => {}
                            Key::Cancel => return Ok(Key::Cancel),
                            _ => break,
                        }
                    }
                    Key::Idle
                }
                Key::Cancel => Key::Cancel,
                _ => Key::Idle,
            }
        }
        key => key,
    })
}

fn check(result: libc::c_int) -> io::Result<()> {
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn wrap(text: &str, width: usize) -> Vec<String> {
    let mut lines = vec![String::new()];
    let mut used = 0;
    for word in text.split_whitespace() {
        let len = word.chars().count();
        if used > 0 && used + 1 + len > width {
            lines.push(String::new());
            used = 0;
        }
        if used > 0 {
            lines.last_mut().unwrap().push(' ');
            used += 1;
        }
        for ch in word.chars() {
            if used == width {
                lines.push(String::new());
                used = 0;
            }
            lines.last_mut().unwrap().push(ch);
            used += 1;
        }
    }
    lines
}
