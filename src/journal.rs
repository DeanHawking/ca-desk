//! Keeps a live record of the commands and file changes of the app.
//! The command panel shows it. Passwords never get here.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

/// Number of commands kept in memory.
const LIMIT: usize = 300;

/// All records, oldest first.
static ENTRIES: Mutex<Vec<Entry>> = Mutex::new(Vec::new());
/// Changes counter, see [`revision`].
static REVISION: AtomicU64 = AtomicU64::new(0);
/// Number of the next record.
static NEXT_ID: AtomicU64 = AtomicU64::new(1);
/// Verbose mode of Easy-RSA, see [`set_verbose`].
static VERBOSE: AtomicBool = AtomicBool::new(false);

/// How a command goes or how it has ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum State {
    Running,
    /// Exit code of the finished command.
    Exited(i32),
    /// The app did it itself, without a command.
    Done,
    /// The command did not start, was stopped or was killed.
    Aborted(String),
}

/// One record: a command or a file change.
#[derive(Clone, Debug)]
pub struct Entry {
    pub id: u64,
    pub title: String,
    /// Command line or a description of what the app did itself.
    pub command: String,
    pub is_command: bool,
    pub dir: PathBuf,
    pub started_at: i64,
    pub state: State,
    started: Instant,
    took: Option<Duration>,
    /// Shared, so that copies of the list stay cheap.
    output: Arc<Vec<u8>>,
}

impl Entry {
    /// True after success.
    pub fn is_ok(&self) -> bool {
        matches!(self.state, State::Exited(0) | State::Done)
    }

    /// Output received so far.
    pub fn output(&self) -> String {
        String::from_utf8_lossy(&self.output).into_owned()
    }

    /// Text for the panel and bug reports, as in a terminal. `time` is the start.
    /// It only grows while the command runs.
    pub fn log(&self, time: &str) -> String {
        // A record starts on a new line even if the one before it has not ended.
        let mut text = if self.is_command {
            let dir = self.dir.display();
            format!("\n# {time} · {} · {dir}\n$ {}\n", self.title, self.command)
        } else {
            format!("\n# {time} · {}\n", self.command)
        };
        text.push_str(&self.output());
        let result = match &self.state {
            State::Running | State::Done => return text,
            State::Exited(code) => format!("Exit code {code}"),
            State::Aborted(why) => why.clone(),
        };
        if !text.ends_with('\n') {
            text.push('\n');
        }
        text.push_str(if self.is_ok() { "✓ " } else { "✗ " });
        text.push_str(&result);
        if let Some(took) = self.took.filter(|_| self.is_command) {
            text.push_str(&format!(" · {:.1} s", took.as_secs_f32()));
        }
        text.push('\n');
        text
    }
}

/// Opens the list even if another thread has failed with it.
fn lock() -> MutexGuard<'static, Vec<Entry>> {
    ENTRIES.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Edits one record and tells the panel to redraw.
fn change(id: u64, edit: impl FnOnce(&mut Entry)) {
    if let Some(entry) = lock().iter_mut().find(|e| e.id == id) {
        edit(entry);
    }
    REVISION.fetch_add(1, Ordering::Release);
}

/// Records what the app did itself, without a command.
pub fn note(title: &str, what: &str, problem: Option<String>) {
    let id = add(title, what, Path::new(""), false);
    finish(id, problem.map_or(State::Done, State::Aborted));
}

/// Records a started command and returns its number.
pub fn begin(title: &str, command: &str, dir: &Path) -> u64 {
    add(title, command, dir, true)
}

/// Adds a record and drops the oldest one over the limit.
fn add(title: &str, command: &str, dir: &Path, is_command: bool) -> u64 {
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let mut entries = lock();
    if entries.len() >= LIMIT {
        entries.remove(0);
    }
    entries.push(Entry {
        id,
        title: title.to_owned(),
        command: command.to_owned(),
        is_command,
        dir: dir.to_path_buf(),
        started_at: crate::clock::now(),
        state: State::Running,
        started: Instant::now(),
        took: None,
        output: Arc::default(),
    });
    drop(entries);
    REVISION.fetch_add(1, Ordering::Release);
    id
}

/// Adds a new piece of output.
pub fn append(id: u64, data: &[u8]) {
    change(id, |e| Arc::make_mut(&mut e.output).extend_from_slice(data));
}

/// Records the end of a command.
pub fn finish(id: u64, state: State) {
    change(id, |e| {
        e.took = Some(e.started.elapsed());
        e.state = state;
    });
}

/// All recorded commands, oldest first.
pub fn entries() -> Vec<Entry> {
    lock().clone()
}

/// Forgets finished commands.
pub fn clear() {
    lock().retain(|e| e.state == State::Running);
    REVISION.fetch_add(1, Ordering::Release);
}

/// Grows with every change, so the panel can tell when to redraw.
pub fn revision() -> u64 {
    REVISION.load(Ordering::Acquire)
}

/// Makes Easy-RSA describe its internal steps.
pub fn set_verbose(on: bool) {
    VERBOSE.store(on, Ordering::Relaxed);
}

/// Tells whether the verbose mode is on.
pub fn verbose() -> bool {
    VERBOSE.load(Ordering::Relaxed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_of_one_record() {
        let mut entry = Entry {
            id: 1,
            title: "build-ca".into(),
            command: "easyrsa build-ca".into(),
            is_command: true,
            dir: "/ca".into(),
            started_at: 0,
            state: State::Running,
            started: Instant::now(),
            took: None,
            output: Arc::new(b"half a line".to_vec()),
        };
        let running = entry.log("10:00:00");
        let start = "\n# 10:00:00 · build-ca · /ca\n$ easyrsa build-ca\nhalf a line";
        assert_eq!(running, start);
        entry.took = Some(Duration::from_millis(1200));
        entry.state = State::Exited(1);
        let finished = format!("{start}\n✗ Exit code 1 · 1.2 s\n");
        assert_eq!(entry.log("10:00:00"), finished);

        // A change made by the app has no command and needs only one line.
        let note = Entry {
            command: "Delete /ca/x".into(),
            is_command: false,
            output: Arc::default(),
            state: State::Done,
            ..entry
        };
        assert_eq!(note.log("10:00:01"), "\n# 10:00:01 · Delete /ca/x\n");
        let failed = Entry {
            state: State::Aborted("No access".into()),
            ..note
        };
        assert!(failed.log("").ends_with("\n✗ No access\n"));
    }
}
