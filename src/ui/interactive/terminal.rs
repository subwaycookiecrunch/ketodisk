use std::io::{self, Write};
use std::mem::MaybeUninit;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};
use std::thread;

const ACCENT: &str = "\x1b[1;38;5;204m";
const MUTED: &str = "\x1b[38;5;132m";
const SELECTED: &str = "\x1b[1;38;5;16;48;5;204m";
const SPINNER: [char; 10] = ['⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧', '⠇', '⠏'];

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
        self.line("")?;
        self.styled_line(text, ACCENT)
    }

    pub(super) fn metric(&mut self, text: &str) -> io::Result<()> {
        self.styled_line(text, ACCENT)
    }

    pub(super) fn line(&mut self, text: &str) -> io::Result<()> {
        self.styled_line(text, "")
    }

    fn paint(&mut self, text: &str, style: &str) -> io::Result<()> {
        if self.color && !style.is_empty() {
            write!(self.out, "{style}{text}\x1b[0m")
        } else {
            write!(self.out, "{text}")
        }
    }

    fn styled_line(&mut self, text: &str, style: &str) -> io::Result<()> {
        let width = Self::size().0;
        let gutter = gutter(width);
        for line in wrap(text, width.saturating_sub(gutter + 1).max(1)) {
            if !line.is_empty() {
                write!(self.out, "{:gutter$}", "")?;
                self.paint(&line, style)?;
            }
            writeln!(self.out)?;
        }
        Ok(())
    }

    pub(super) fn menu(&mut self, choices: &[(&str, &str)]) -> io::Result<Option<usize>> {
        let mut selected = 0;
        let mut previous_rows = 0;
        let mut previous_width = 0;
        loop {
            let (width, height) = Self::size();
            if self.ansi && width == previous_width && previous_rows > 0 && previous_rows < height {
                write!(self.out, "\x1b[{previous_rows}A\r\x1b[J")?;
            }
            previous_rows = self.draw_menu(choices, selected, width, height)?;
            previous_width = width;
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

    fn draw_menu(
        &mut self,
        choices: &[(&str, &str)],
        selected: usize,
        width: usize,
        height: usize,
    ) -> io::Result<usize> {
        let gutter = gutter(width);
        let span = width.saturating_sub(gutter + 1).clamp(1, 68);
        let column = choices.iter().map(|(label, _)| label.len()).max().unwrap() + 3;
        let rule = if self.ansi { '─' } else { '-' };
        let rail: String = std::iter::repeat_n(rule, span).collect();
        let rails = height >= choices.len() + 5;
        let mut rows = 0;
        if rails {
            self.styled_line(&rail, MUTED)?;
            rows += 1;
        }
        for (index, (label, detail)) in choices.iter().enumerate() {
            let active = index == selected;
            let marker = match (active, self.ansi) {
                (true, true) => '▸',
                (true, false) => '>',
                (false, _) => ' ',
            };
            let number = index + 1;
            let details_fit = !detail.is_empty() && span >= column + 5 + detail.len();
            for (offset, line) in wrap(label, span.saturating_sub(5).max(1))
                .iter()
                .enumerate()
            {
                write!(self.out, "{:gutter$}", "")?;
                if span <= 5 {
                    self.paint(line, if active { SELECTED } else { "" })?;
                } else if offset > 0 {
                    self.paint(&format!("     {line}"), if active { SELECTED } else { "" })?;
                } else if active {
                    let row = if details_fit {
                        format!("{marker} {number}. {line:column$}{detail}")
                    } else {
                        format!("{marker} {number}. {line}")
                    };
                    if self.color {
                        self.paint(&format!("{row:span$}"), SELECTED)?;
                    } else {
                        write!(self.out, "{row}")?;
                    }
                } else {
                    write!(self.out, "  {number}. ")?;
                    if details_fit {
                        write!(self.out, "{line:column$}")?;
                        self.paint(detail, MUTED)?;
                    } else {
                        write!(self.out, "{line}")?;
                    }
                }
                writeln!(self.out)?;
                rows += 1;
            }
        }
        if rails {
            self.styled_line(&rail, MUTED)?;
            rows += 1;
        }
        let help = if span >= 59 && self.ansi {
            format!(
                "↑ ↓ Move · 1–{} Select · Enter Open · Q / Esc Quit",
                choices.len()
            )
        } else if span >= 35 && self.ansi {
            "↑ ↓ Move · Enter Open · Q Quit".to_owned()
        } else if span >= 27 {
            "Arrows / Enter / Q to quit".to_owned()
        } else {
            "Enter / Q".to_owned()
        };
        self.styled_line(&help, MUTED)?;
        Ok(rows + wrap(&help, width.saturating_sub(gutter + 1).max(1)).len())
    }

    pub(super) fn folder_input(&mut self) -> io::Result<Option<Vec<u8>>> {
        self.line("Drag a folder from Finder or type its path.")?;
        if Self::size().0 >= 46 {
            self.styled_line("Enter scans · Esc quits · Ctrl+U clears", MUTED)?;
        } else {
            self.styled_line("Enter scans · Esc quits", MUTED)?;
        }
        let mut input = Vec::new();
        let padding = gutter(Self::size().0);
        write!(self.out, "{:padding$}", "")?;
        self.paint("> ", ACCENT)?;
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
                let width = Self::size().0;
                let gutter = gutter(width);
                let available = width.saturating_sub(gutter + 3);
                let text = String::from_utf8_lossy(&input);
                let tail: String = text
                    .chars()
                    .skip(text.chars().count().saturating_sub(available))
                    .map(printable)
                    .collect();
                write!(self.out, "\r\x1b[K{:gutter$}", "")?;
                self.paint("> ", ACCENT)?;
                write!(self.out, "{tail}")?;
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
        progress: Option<(&AtomicUsize, usize)>,
        run: impl FnOnce(&AtomicBool) -> io::Result<T> + Send,
    ) -> io::Result<(io::Result<T>, bool)> {
        self.title(message)?;
        self.styled_line("Esc / Q / Ctrl+C to stop", MUTED)?;
        let mut frame = 0;
        let mut checked = progress.map(|(_, total)| (0, total));
        self.draw_work(checked, frame)?;
        self.out.flush()?;
        let cancelled = AtomicBool::new(false);
        thread::scope(|scope| {
            let worker = scope.spawn(|| run(&cancelled));
            let input = (|| -> io::Result<()> {
                while !worker.is_finished() {
                    if key(75)?.quits() {
                        cancelled.store(true, Relaxed);
                        self.finish_work_line()?;
                        self.line("Stopping safely. Waiting for current work to finish…")?;
                        self.out.flush()?;
                        break;
                    }
                    let latest = progress.map(|(count, total)| (count.load(Relaxed), total));
                    if self.ansi || latest != checked {
                        frame = (frame + 1) % SPINNER.len();
                        checked = latest;
                        self.draw_work(checked, frame)?;
                        self.out.flush()?;
                    }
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
                let latest = progress.map(|(count, total)| (count.load(Relaxed), total));
                if latest != checked {
                    self.draw_work(latest, frame)?;
                }
                if self.ansi && latest.is_none() {
                    write!(self.out, "\r\x1b[K")?;
                } else {
                    self.finish_work_line()?;
                }
            }
            Ok((result, cancelled.load(Relaxed)))
        })
    }

    fn finish_work_line(&mut self) -> io::Result<()> {
        if self.ansi {
            writeln!(self.out)?;
        }
        Ok(())
    }

    fn draw_work(&mut self, checked: Option<(usize, usize)>, frame: usize) -> io::Result<()> {
        if !self.ansi {
            if let Some((count, total)) = checked {
                self.line(&format!("Files checked: {count} / {total}"))?;
            }
            return Ok(());
        }
        let width = Self::size().0;
        let gutter = gutter(width);
        let span = width.saturating_sub(gutter + 1);
        write!(self.out, "\r\x1b[K{:gutter$}", "")?;
        let Some((count, total)) = checked else {
            return self.paint(&SPINNER[frame].to_string(), ACCENT);
        };
        let label = format!("Files checked: {count} / {total}");
        let bar = span.saturating_sub(label.len() + 3).min(24);
        if bar >= 8 && total > 0 {
            let filled = count.min(total).saturating_mul(bar) / total;
            self.paint(&"━".repeat(filled), ACCENT)?;
            self.paint(&"─".repeat(bar - filled), MUTED)?;
            write!(self.out, "   ")?;
        }
        if label.len() <= span {
            write!(self.out, "{label}")
        } else {
            let compact: String = format!("{count}/{total}").chars().take(span).collect();
            write!(self.out, "{compact}")
        }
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

fn gutter(width: usize) -> usize {
    if width >= 28 {
        2
    } else {
        0
    }
}

fn printable(ch: char) -> char {
    if ch.is_control() {
        '�'
    } else {
        ch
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
        for ch in word.chars().map(printable) {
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
