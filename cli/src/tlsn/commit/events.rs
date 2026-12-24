//! The run file, `run.jsonl` in the slot directory (format `guard-run/2`,
//! `docs/RUN-FILE.md`): a header, then one line for each thing that happens, as
//! it happens. It holds no key, even if a page or a reply repeats it, and no HTTP
//! header. An error here never stops a run.

use super::session::now;
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};
use tracing::warn;

#[derive(Debug, Default)]
struct State {
    path: Option<PathBuf>,
    /// The API key, which no line may hold.
    secret: String,
    /// Fields for events that are still to come, by kind and step.
    known: BTreeMap<(String, u32), Map<String, Value>>,
}

/// Does nothing until [`EventLog::start`].
#[derive(Debug, Default)]
pub struct EventLog(Mutex<State>);

impl EventLog {
    fn state(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Writes to `path` from now on, without `secret`. A run that is started
    /// again goes on in its file, which has its header already.
    pub fn start(&self, path: &Path, secret: &str, header: Value) {
        drop_half_line(path);
        *self.state() = State {
            path: Some(path.to_path_buf()),
            secret: secret.into(),
            known: BTreeMap::new(),
        };
        if std::fs::metadata(path).map_or(true, |m| m.len() == 0) {
            self.write(&header);
            if std::fs::metadata(path).map_or(true, |m| m.len() == 0) {
                *self.state() = State::default(); // no file without its header
            }
        }
    }

    /// `text` without the key, for a text that is cut before it is logged: the
    /// file must not hold a part of the key either.
    pub fn without_key(&self, text: &str) -> String {
        match self.state().secret.as_str() {
            "" => text.into(),
            key => text.replace(key, "[key]"),
        }
    }

    /// Adds `fields` to the event `kind` of `step` once it is logged: the
    /// connection knows when something happens, the agent knows what it means.
    pub fn know(&self, kind: &str, step: u32, fields: Value) {
        let mut state = self.state();
        let known = state.known.entry((kind.into(), step)).or_default();
        known.extend(fields.as_object().cloned().unwrap_or_default());
    }

    /// Appends an event of `step`, of now unless a field `t` (Unix ms) says
    /// otherwise.
    pub fn log_step(&self, kind: &str, step: u32, fields: Value) {
        self.know(kind, step, fields);
        let known = self.state().known.remove(&(kind.into(), step));
        let mut event = json!({"t": now_ms(), "kind": kind, "step": step});
        extend(&mut event, known.unwrap_or_default());
        self.write(&event);
    }

    /// Appends an event of now that belongs to no step.
    pub fn log(&self, kind: &str, fields: Value) {
        let mut event = json!({"t": now_ms(), "kind": kind});
        extend(&mut event, fields.as_object().cloned().unwrap_or_default());
        self.write(&event);
    }

    /// Appends the last event. Nothing is written after it, until the next
    /// [`EventLog::start`].
    pub fn finish(&self, kind: &str, fields: Value) {
        self.log(kind, fields);
        *self.state() = State::default();
    }

    fn write(&self, line: &Value) {
        let state = self.state();
        let Some(path) = &state.path else { return };
        let mut text = format!("{line}\n");
        if !state.secret.is_empty() {
            text = text.replace(&state.secret, "[key]");
        }
        if let Err(e) = append(path, &text) {
            warn!("run file {}: {e}", path.display());
        }
    }
}

/// Appends all of `text` or, on a full disk, nothing.
fn append(path: &Path, text: &str) -> std::io::Result<()> {
    let mut file = OpenOptions::new().create(true).append(true).open(path)?;
    let before = file.metadata()?.len();
    file.write_all(text.as_bytes())
        .inspect_err(|_| drop(file.set_len(before)))
}

/// Cuts a last line that an agent did not finish writing when it died.
fn drop_half_line(path: &Path) {
    let Ok(text) = std::fs::read(path) else {
        return;
    };
    let whole = text.iter().rposition(|b| *b == b'\n').map_or(0, |i| i + 1);
    if whole < text.len() {
        let file = OpenOptions::new().write(true).open(path);
        if let Err(e) = file.and_then(|f| f.set_len(whole as u64)) {
            warn!("run file {}: {e}", path.display());
        }
    }
}

/// Unix time in ms, as in the run file.
pub fn now_ms() -> u64 {
    now().as_millis() as u64
}

fn extend(event: &mut Value, fields: Map<String, Value>) {
    for (k, v) in fields {
        if !v.is_null() {
            event[k] = v;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_run_file_has_one_header_and_a_line_for_each_event() {
        let path = std::env::temp_dir().join(format!("guard-run-{}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let log = EventLog::default();
        log.log("start", json!({}));
        assert!(!path.exists());

        log.start(&path, "", json!({"format": "guard-run/2"}));
        log.know("reply", 0, json!({"t": 5, "bytes": 7}));
        log.log_step("connect", 0, json!({"server": "a", "setupMs": null}));
        log.log_step("reply", 0, json!({"value": "b"}));
        log.start(&path, "", json!({"format": "guard-run/2"}));
        log.log_step("reply", 0, json!({"t": 6}));
        let text = std::fs::read_to_string(&path).unwrap();
        let lines: Vec<Value> = text
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(lines.len(), 4);
        assert_eq!(lines[0], json!({"format": "guard-run/2"}));
        assert!(lines[1]["t"].as_u64() > Some(1_700_000_000_000));
        assert_eq!(
            (&lines[1]["server"], lines[1].get("setupMs")),
            (&json!("a"), None)
        );
        let reply = json!({"t": 5, "kind": "reply", "step": 0, "bytes": 7, "value": "b"});
        assert_eq!(lines[2], reply);
        assert_eq!(lines[3], json!({"t": 6, "kind": "reply", "step": 0}));
        log.finish("end", json!({"word": "yes"}));
        log.log("end", json!({"word": "no"}));
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(text.lines().count(), 5);
        assert!(text.lines().last().unwrap().contains("yes"));
        std::fs::remove_file(&path).unwrap();
        // A file that cannot be written changes nothing.
        log.start(Path::new("/nowhere/run"), "", json!({}));
        log.log("end", json!({}));
    }

    #[test]
    fn no_line_holds_the_key_and_a_half_line_goes() {
        let path = std::env::temp_dir().join(format!("guard-key-{}", std::process::id()));
        std::fs::write(&path, "{\"format\":\"guard-run/2\"}\n{\"t\":1,\"ki").unwrap();
        let log = EventLog::default();
        log.start(&path, "sk-test-1", json!({}));
        log.know("reply", 0, json!({"value": "key=sk-test-1;"}));
        log.log_step("reply", 0, json!({"call": {"input": {"sk-test-1": 1}}}));
        log.finish("end", json!({"reason": "the key is sk-test-1"}));
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(!text.contains("sk-test-1"), "{text}");
        assert!(text.contains("key=[key];"));
        assert_eq!(text.lines().count(), 3);
        for line in text.lines() {
            serde_json::from_str::<Value>(line).unwrap();
        }
        // It died in the header.
        std::fs::write(&path, "{\"format\":\"gua").unwrap();
        log.start(&path, "sk-test-1", json!({"format": "guard-run/2"}));
        assert_eq!(log.without_key("sk-test-1!"), "[key]!");
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(text, "{\"format\":\"guard-run/2\"}\n");
        std::fs::remove_file(&path).unwrap();
    }
}
