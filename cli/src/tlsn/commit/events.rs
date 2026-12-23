//! `[guard] event_log`: what happens in a run, as it happens, for a live view
//! (format `guard-run/1`). It holds no key and no header, and an error here
//! never stops a run.

use super::session::now;
use serde_json::{json, Value};
use std::fs::OpenOptions;
use std::io::Write;
use std::path::PathBuf;
use std::sync::Mutex;
use tracing::warn;

#[derive(Debug)]
struct File {
    path: PathBuf,
    /// The number of the next line, over all runs that wrote to the file.
    seq: usize,
}

#[derive(Debug, Default)]
pub struct EventLog(Option<Mutex<File>>);

impl EventLog {
    pub fn new(path: Option<PathBuf>) -> Self {
        Self(path.map(|path| {
            let seq = std::fs::read_to_string(&path).map_or(0, |t| t.lines().count());
            Mutex::new(File { path, seq })
        }))
    }

    /// Appends an event of now, unless `fields` has another `t` (Unix ms).
    pub fn log(&self, kind: &str, fields: Value) {
        let Some(file) = &self.0 else { return };
        let mut file = file.lock().unwrap_or_else(|e| e.into_inner());
        let mut event = json!({"seq": file.seq, "t": now().as_millis() as u64, "kind": kind});
        for (k, v) in fields.as_object().into_iter().flatten() {
            event[k] = v.clone();
        }
        let opened = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&file.path);
        match opened.and_then(|mut f| f.write_all(format!("{event}\n").as_bytes())) {
            Ok(()) => file.seq += 1,
            Err(e) => warn!("event log {}: {e}", file.path.display()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn events_are_numbered_lines() {
        let path = std::env::temp_dir().join(format!("guard-events-{}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        EventLog::default().log("connect", json!({}));
        EventLog::new(Some(path.clone())).log("connect", json!({"step": 0}));
        EventLog::new(Some(path.clone())).log("commit", json!({"t": 5}));
        let text = std::fs::read_to_string(&path).unwrap();
        let events: Vec<Value> = text
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(events.len(), 2);
        assert!(events[0]["t"].as_u64() > Some(1_700_000_000_000));
        assert_eq!(events[0]["step"], 0);
        assert_eq!(events[1], json!({"seq": 1, "t": 5, "kind": "commit"}));
        std::fs::remove_file(&path).unwrap();
        // A log that cannot be written changes nothing.
        EventLog::new(Some("/nowhere/events".into())).log("connect", json!({}));
    }
}
