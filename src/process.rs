//! Starts external programs, limits their time and output, and records them
//! in the journal. Only this module starts programs.
#![allow(clippy::disallowed_methods)]

use crate::journal::{self, State};
use anyhow::{Context, Result, bail};
use std::io::{PipeReader, Read};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::{Arc, Mutex, PoisonError, mpsc};
use std::time::{Duration, Instant};

/// Size of the output that is kept from the beginning and from the end.
const HEAD: usize = 1 << 20;
const TAIL: usize = 64 << 10;
/// Time for the output to close after the command has ended.
const GRACE: Duration = Duration::from_secs(2);

/// Runs a command and records it with its live output in the journal.
pub fn run_logged(cmd: Command, title: &str, limit: Duration) -> Result<(bool, String)> {
    let program = Path::new(cmd.get_program()).file_name().unwrap_or_default();
    let shown = std::iter::once(program)
        .chain(cmd.get_args())
        .map(|a| quote(&a.to_string_lossy()))
        .collect::<Vec<_>>()
        .join(" ");
    let dir = match cmd.get_current_dir() {
        Some(dir) => dir.to_path_buf(),
        None => std::env::current_dir().unwrap_or_default(),
    };
    let id = journal::begin(title, &shown, &dir);
    let result = run_bounded(cmd, limit, move |data| journal::append(id, data));
    let state = match &result {
        Ok((status, _)) => match status.code() {
            Some(code) => State::Exited(code),
            None => State::Aborted(status.to_string()),
        },
        Err(e) => State::Aborted(format!("{e:#}")),
    };
    journal::finish(id, state);
    result.map(|(status, out)| (status.success(), out))
}

/// Runs a program and stops it together with its descendants on timeout.
/// `seen` gets the output while the program is running.
fn run_bounded(
    mut cmd: Command,
    limit: Duration,
    seen: impl FnMut(&[u8]) + Send + 'static,
) -> Result<(ExitStatus, String)> {
    // One pipe for both streams keeps the order of lines.
    let (reader, writer) = std::io::pipe()?;
    cmd.env("LC_ALL", "C.UTF-8")
        .stdin(Stdio::null())
        .stdout(writer.try_clone()?)
        .stderr(writer);
    detach(&mut cmd);
    let mut child = cmd
        .spawn()
        .with_context(|| format!("Cannot start {}", cmd.get_program().to_string_lossy()))?;
    // Closes our copies of the pipe, so reading ends together with the child.
    drop(cmd);

    let output = Arc::new(Mutex::new(Output::new(seen)));
    let closed = collect(reader, output.clone());
    let is_open = || closed.recv_timeout(GRACE) == Err(mpsc::RecvTimeoutError::Timeout);
    let status = wait(&mut child, limit);
    // A program that the command left behind may keep the output open.
    if is_open() {
        kill_group(&child);
        is_open();
    }
    let text = lock(&output).finish();
    match status {
        Some(status) => Ok((status, text)),
        None => bail!("The command took too long and was stopped"),
    }
}

/// Starts the program in its own group without a terminal,
/// so OpenSSL cannot stop to ask for a password.
fn detach(cmd: &mut Command) {
    // SAFETY: setsid is async-signal-safe and touches no Rust state.
    unsafe {
        cmd.pre_exec(|| match libc::setsid() {
            -1 => Err(std::io::Error::last_os_error()),
            _ => Ok(()),
        });
    }
}

/// Stops the child and everything it has started.
fn kill_group(child: &Child) {
    // SAFETY: the group belongs to the child. Its number is not reused while
    // the child is not waited for or a member of the group is alive.
    unsafe { libc::kill(-(child.id() as libc::pid_t), libc::SIGKILL) };
}

/// Waits for the child. None if it was stopped because of the time limit.
fn wait(child: &mut Child, limit: Duration) -> Option<ExitStatus> {
    let deadline = Instant::now() + limit;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Some(status),
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(20)),
            _ => {
                kill_group(child);
                child.wait().ok();
                return None;
            }
        }
    }
}

/// Reads the output in another thread. The result disconnects when the output is closed.
fn collect<F: FnMut(&[u8]) + Send + 'static>(
    mut reader: PipeReader,
    output: Arc<Mutex<Output<F>>>,
) -> mpsc::Receiver<()> {
    let (open, closed) = mpsc::channel();
    std::thread::spawn(move || {
        // Dropped together with the thread.
        let _open = open;
        let mut buf = [0u8; 8192];
        loop {
            match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(count) => {
                    if !lock(&output).add(&buf[..count]) {
                        break;
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => break,
            }
        }
    });
    closed
}

/// Opens the output even if another thread has failed with it.
fn lock<T>(output: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    output.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Output of a command. A long one loses its middle part, so memory is limited.
struct Output<F> {
    head: Vec<u8>,
    tail: Vec<u8>,
    skipped: usize,
    finished: bool,
    seen: F,
}

impl<F: FnMut(&[u8])> Output<F> {
    /// Creates an empty output. `seen` gets everything that is kept.
    fn new(seen: F) -> Self {
        Output {
            head: Vec::new(),
            tail: Vec::new(),
            skipped: 0,
            finished: false,
            seen,
        }
    }

    /// Adds data. Returns false when nobody waits for it any more.
    fn add(&mut self, data: &[u8]) -> bool {
        if self.finished {
            return false;
        }
        let (first, rest) = data.split_at(data.len().min(HEAD - self.head.len()));
        if !first.is_empty() {
            (self.seen)(first);
            self.head.extend_from_slice(first);
        }
        self.tail.extend_from_slice(rest);
        if self.tail.len() > 2 * TAIL {
            self.cut();
        }
        true
    }

    /// Leaves only the end of the second part.
    fn cut(&mut self) {
        let extra = self.tail.len().saturating_sub(TAIL);
        self.tail.drain(..extra);
        self.skipped += extra;
    }

    /// Returns the text with a note about the missing part.
    fn finish(&mut self) -> String {
        self.finished = true;
        self.cut();
        let mut end = Vec::new();
        if self.skipped > 0 {
            let note = format!(
                "\n[The output is too long: {} bytes are not shown]\n",
                self.skipped
            );
            end.extend_from_slice(note.as_bytes());
        }
        end.append(&mut self.tail);
        if !end.is_empty() {
            (self.seen)(&end);
            self.head.append(&mut end);
        }
        String::from_utf8_lossy(&std::mem::take(&mut self.head)).into_owned()
    }
}

/// Quotes an argument, so the shown command can be pasted into a terminal.
fn quote(arg: &str) -> String {
    let plain = |c: char| c.is_ascii_alphanumeric() || "-_=./:,+@".contains(c);
    if !arg.is_empty() && arg.chars().all(plain) {
        arg.to_owned()
    } else {
        format!("'{}'", arg.replace('\'', "'\\''"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_hanging_child_is_stopped_with_its_descendants() {
        let mut cmd = Command::new("sh");
        cmd.args(["-c", "sleep 60 & sleep 60"]);
        let start = Instant::now();
        assert!(run_bounded(cmd, Duration::from_millis(200), |_| ()).is_err());
        assert!(start.elapsed() < Duration::from_secs(5));
    }

    /// A background program holds the output open after the command.
    #[test]
    fn programs_left_behind_do_not_block() {
        for (script, ok) in [
            ("echo hi; sleep 30 & exit 0", true),
            ("echo hi; setsid sleep 9 & sleep 30", false),
        ] {
            let mut cmd = Command::new("sh");
            cmd.args(["-c", script]);
            let start = Instant::now();
            let result = run_bounded(cmd, Duration::from_millis(300), |_| ());
            assert!(start.elapsed() < Duration::from_secs(6), "{script}");
            assert_eq!(result.is_ok(), ok, "{script}");
            if let Ok((_, text)) = result {
                assert_eq!(text, "hi\n");
            }
        }
    }

    #[test]
    fn long_output_is_cut_in_the_middle() {
        for stream in ["", " >&2"] {
            let mut cmd = Command::new("sh");
            let script = format!("(echo first; yes | head -c 50000000; echo last){stream}");
            cmd.args(["-c", &script]);
            let seen = Arc::new(Mutex::new(0));
            let count = seen.clone();
            let add = move |data: &[u8]| *lock(&count) += data.len();
            let (_, text) = run_bounded(cmd, Duration::from_secs(30), add).unwrap();
            assert!(text.len() < HEAD + 2 * TAIL);
            assert_eq!(*lock(&seen), text.len());
            assert!(text.starts_with("first\n") && text.ends_with("last\n"));
            assert!(text.contains("The output is too long"));
        }
    }

    #[test]
    fn large_output_does_not_block() {
        let mut cmd = Command::new("sh");
        cmd.args([
            "-c",
            "yes | head -c 500000; yes | head -c 500000 >&2; exit 3",
        ]);
        let (status, out) = run_bounded(cmd, Duration::from_secs(20), |_| ()).unwrap();
        assert_eq!(status.code(), Some(3));
        assert_eq!(out.len(), 1_000_000);
    }

    #[test]
    fn output_is_visible_while_the_command_runs() {
        let mut cmd = Command::new("sh");
        cmd.args(["-c", "echo one; echo two >&2; sleep 1; echo three; exit 7"]);
        let run = std::thread::spawn(move || run_logged(cmd, "live-test", Duration::from_secs(20)));
        let find = || {
            journal::entries()
                .into_iter()
                .find(|e| e.title == "live-test")
        };
        std::thread::sleep(Duration::from_millis(500));
        let entry = find().unwrap();
        assert_eq!(
            (entry.state.clone(), entry.output().as_str()),
            (State::Running, "one\ntwo\n")
        );
        run.join().unwrap().unwrap();
        let entry = find().unwrap();
        assert_eq!(
            (entry.state.clone(), entry.output().as_str()),
            (State::Exited(7), "one\ntwo\nthree\n")
        );
    }
}
