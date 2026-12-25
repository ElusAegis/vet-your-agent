//! The Agent Identity Document `guard-aid/2`: who thinks, what the agent may touch, and how a run is tied together.
//!
//! [`Aid::parse`] is the one reader of the format. The agent runs what it returns, guard's importer turns it into the
//! policy that the proof is checked against, and the website shows its errors (`wasm`). It
//! refuses every member that nobody would enforce, and every value that could not work in a run. A program may support
//! less than the format: this agent asks for one page at a time.
//!
//! What it does not decide: whether the contracts at the addresses are the right ones, and whether the document fits
//! the notary's limits (`agent --print-plan`).

mod call;
mod check;
mod document;
pub mod examples;
mod json;
#[cfg(target_arch = "wasm32")]
mod wasm;

use std::fmt;

pub use call::{selector, Hole, Word, ACCOUNT};
pub use document::*;

pub const VERSION: &str = "guard-aid/2";

/// How long an API key of the one [`Api`] can be. The proof hides the key and nobody sees what is hidden,
/// so this is also the most that a provider can hide. Keys of 106 and 108 characters are known. No document says it.
pub const MAX_API_KEY_BYTES: u32 = 120;

/// A document that passed every check.
#[derive(Debug, Clone)]
pub struct Aid {
    pub document: Document,
    /// Keccak-256 of [`Aid::canonical`]. The account pins it.
    pub hash: [u8; 32],
    /// The document in its one canonical form (RFC 8785).
    pub canonical: String,
}

impl Aid {
    /// Reads and checks a document.
    ///
    /// # Errors
    /// All problems that the checks find, or the first one if the document does not have the form of an AID.
    pub fn parse(text: &str) -> Result<Self, Problems> {
        let value = json::parse(text)?;
        let version = value.get("version").and_then(|v| v.as_str());
        // The version first: the members of another version would only confuse.
        if version != Some(VERSION) {
            return Err(Problems::one("version", format!("is not {VERSION}")));
        }
        // An earlier layout of the same version, which nobody else knows.
        for (member, now) in [
            (
                "commit",
                "agent.proof.commit and the proof of each page tool",
            ),
            (
                "time",
                "run.firstCommitSecs, run.deadlineSecs and proof.commit.withinSecs",
            ),
            (
                "notaries",
                "agent.proof.notaries and the proof of each page tool",
            ),
        ] {
            if value.get(member).is_some() {
                return Err(Problems::one(member, format!("stands in {now} now")));
            }
        }
        let canonical = json::canonical(&value)?;
        let document = Document::read(value)?;
        check::check(&document)?;
        Ok(Self {
            hash: call::keccak256(canonical.as_bytes()),
            document,
            canonical,
        })
    }
}

/// One thing that is wrong, and where: `tools[2].limits.sites`. The path is empty if it is the whole document.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Problem {
    pub path: String,
    pub message: String,
}

impl fmt::Display for Problem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &*self.path {
            "" => write!(f, "{}", self.message),
            path => write!(f, "{path}: {}", self.message),
        }
    }
}

/// Why a document is refused: at least one problem.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
#[serde(transparent)]
pub struct Problems(pub Vec<Problem>);

impl Problems {
    fn one(path: impl Into<String>, message: impl Into<String>) -> Self {
        let mut problems = Self::default();
        problems.add(path, message);
        problems
    }

    fn add(&mut self, path: impl Into<String>, message: impl Into<String>) {
        self.0.push(Problem {
            path: path.into(),
            message: message.into(),
        });
    }
}

impl fmt::Display for Problems {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, problem) in self.0.iter().enumerate() {
            write!(f, "{}{problem}", if i == 0 { "" } else { "; " })?;
        }
        Ok(())
    }
}

impl std::error::Error for Problems {}
