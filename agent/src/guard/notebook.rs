//! The private notebook of an account (guard `docs/NOTEBOOK.md`): text that the host keeps, that the
//! model reads at the end of its first message and changes with two tools. The chain holds only
//! a salted hash of it, its root.
//!
//! Every text here, and every rule of an edit, is that of guard's proof program
//! (`zk/session/src/notebook.rs`). A run in which one of them differs cannot be proven.

use super::eth::{hex0x, parse_b32, Address};
use anyhow::{ensure, Context, Result};
use rand::TryRngCore;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

const TAG: &[u8] = b"GUARD-NOTEBOOK-v1";
const OPEN: &str = "\n\nYour notebook (private; change it with the notebook tools):\n";
const CLOSE: &str = "\nEnd of notebook.";

const NOT_FOUND: &str = "old text not found";
const NOT_UNIQUE: &str = "old text is not unique";
const EMPTY_OLD: &str = "old text is empty";
const FULL: &str = "notebook would be too long";
const EMPTY_APPEND: &str = "text is empty";

/// The arguments of the two tools, in order.
pub const APPEND_ARGS: [&str; 1] = ["text"];
pub const REPLACE_ARGS: [&str; 2] = ["old", "new"];

/// What an AID says of the notebook.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotebookTools {
    /// The tool that adds a line.
    pub append: String,
    /// The tool that changes one place.
    pub replace: String,
    /// The most bytes that the notebook may hold.
    pub bytes: usize,
}

impl NotebookTools {
    /// The arguments of the tool `name`, if it is one of the two.
    pub fn args(&self, name: &str) -> Option<&'static [&'static str]> {
        if name == self.append {
            Some(&APPEND_ARGS)
        } else if name == self.replace {
            Some(&REPLACE_ARGS)
        } else {
            None
        }
    }

    /// Applies one call to `text`: whether it succeeded, and its result for the model.
    pub fn edit(&self, text: &mut String, name: &str, args: &[String]) -> Result<(bool, String)> {
        let edited = match args {
            [add] if name == self.append => append(text, add),
            [old, new] if name == self.replace => replace(text, old, new),
            _ => anyhow::bail!("no notebook tool '{name}' with {} arguments", args.len()),
        };
        Ok(match edited {
            Ok(new) if new.len() <= self.bytes => {
                *text = new;
                (true, format!("ok: {} of {} bytes", text.len(), self.bytes))
            }
            Ok(_) => (false, FULL.into()),
            Err(why) => (false, why.into()),
        })
    }
}

fn append(text: &str, add: &str) -> Result<String, &'static str> {
    match (text, add) {
        (_, "") => Err(EMPTY_APPEND),
        ("", _) => Ok(add.into()),
        _ => Ok(format!("{text}\n{add}")),
    }
}

fn replace(text: &str, old: &str, new: &str) -> Result<String, &'static str> {
    if old.is_empty() {
        return Err(EMPTY_OLD);
    }
    match text.matches(old).count() {
        0 => Err(NOT_FOUND),
        1 => Ok(text.replacen(old, new, 1)),
        _ => Err(NOT_UNIQUE),
    }
}

/// What the first message ends with.
pub fn block(text: &str) -> String {
    format!("{OPEN}{text}{CLOSE}")
}

/// [`block`] with the notebook of `bytes` bytes that takes the most room in a request.
pub fn longest_block(bytes: usize) -> String {
    // A control character takes the most bytes.
    block(&"\u{1}".repeat(bytes))
}

/// The notebook as the chain has it: zero for the empty one.
pub fn root(salt: &[u8; 32], text: &str) -> [u8; 32] {
    if text.is_empty() {
        return [0; 32];
    }
    let hash = Sha256::new().chain_update(TAG).chain_update(salt);
    hash.chain_update(text).finalize().into()
}

/// The notebook that a run starts from, and the salt of the one that it leaves.
#[derive(Clone, PartialEq, Eq)]
pub struct Notebook {
    pub text: String,
    salt: [u8; 32],
    salt_new: [u8; 32],
}

impl Notebook {
    fn new(text: String, salt: [u8; 32]) -> Result<Self> {
        let mut salt_new = [0; 32];
        rand::rngs::OsRng.try_fill_bytes(&mut salt_new)?;
        Ok(Self {
            text,
            salt,
            salt_new,
        })
    }

    /// The member `notebook` of the trace bundle, for guard's importer.
    pub fn bundle(&self) -> Value {
        json!({"text": self.text, "salt": hex0x(&self.salt), "saltNew": hex0x(&self.salt_new)})
    }

    /// The roots before and after a run that leaves `text`. An unchanged notebook keeps its root.
    pub fn roots(&self, text: &str) -> ([u8; 32], [u8; 32]) {
        let prev = root(&self.salt, &self.text);
        let new = match text == self.text {
            true => prev,
            false => root(&self.salt_new, text),
        };
        (prev, new)
    }
}

/// The notebooks of all runs, each in a file named by its root: `<dir>/<account>/<root>.json`.
/// A run starts from the one whose root the chain has, so a run may keep its notebook before the
/// proof lands, and a proof that never lands changes nothing.
#[derive(Debug, Clone)]
pub struct NotebookStore {
    dir: PathBuf,
}

impl NotebookStore {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    fn path(&self, account: &Address, root: &[u8; 32]) -> PathBuf {
        let file = format!("{}.json", hex0x(root));
        self.dir.join(account.to_hex()).join(file)
    }

    /// The notebook with the root that the chain has. Its text is nowhere else, so without the file
    /// the owner has to start again with an empty one.
    pub fn open(&self, account: &Address, on_chain: &[u8; 32], max: usize) -> Result<Notebook> {
        if *on_chain == [0; 32] {
            return Notebook::new(String::new(), [0; 32]);
        }
        let path = self.path(account, on_chain);
        let file = match std::fs::read(&path) {
            Err(e) if e.kind() == ErrorKind::NotFound => anyhow::bail!(
                "the account's notebook is not in {}: put the file back (the folder of the run that wrote it has \
                 the old text with `saltNew` in its trace-bundle.json, and the edits in model-calls.jsonl), or let \
                 the account call resetNotebook() on its verifier, which empties the notebook",
                path.display()
            ),
            file => file.with_context(|| format!("reading {}", path.display()))?,
        };
        let (text, salt) = read(&file).with_context(|| path.display().to_string())?;
        ensure!(
            root(&salt, &text) == *on_chain,
            "{} was changed: it does not give the root in its name",
            path.display()
        );
        ensure!(
            text.len() <= max,
            "the notebook has {} bytes, and the AID allows {max}: the account has to call resetNotebook()",
            text.len()
        );
        Notebook::new(text, salt)
    }

    /// Keeps the notebook that a run leaves. `None` if it is empty or the one from before.
    pub fn save(
        &self,
        account: &Address,
        notebook: &Notebook,
        text: &str,
    ) -> Result<Option<PathBuf>> {
        if text.is_empty() || text == notebook.text {
            return Ok(None);
        }
        let path = self.path(account, &notebook.roots(text).1);
        let file = json!({"text": text, "salt": hex0x(&notebook.salt_new)});
        write_private(&path, &file.to_string())
            .with_context(|| format!("writing {}", path.display()))?;
        Ok(Some(path))
    }
}

/// The text and the salt of a file.
fn read(file: &[u8]) -> Result<(String, [u8; 32])> {
    let file: Value = serde_json::from_slice(file)?;
    let text = file["text"].as_str().context("no text")?;
    let salt = file["salt"].as_str().context("no salt")?;
    Ok((text.into(), parse_b32(salt)?))
}

/// Writes a file that only its owner may read, whole or not at all.
fn write_private(path: &Path, text: &str) -> Result<()> {
    use std::io::Write;
    let dir = path.parent().context("a file without a directory")?;
    private_dir(dir)?;
    let part = path.with_extension("tmp");
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(&part)?;
    file.write_all(text.as_bytes())?;
    // The proof makes this root the only one that the next run can start from.
    file.sync_all()?;
    std::fs::rename(&part, path)?;
    Ok(std::fs::File::open(dir)?.sync_all()?)
}

/// Makes a folder that only its owner may open.
pub fn private_dir(dir: &Path) -> Result<()> {
    let made = std::fs::create_dir_all(dir);
    #[cfg(unix)]
    let made = made.and_then(|()| {
        let owner = std::os::unix::fs::PermissionsExt::from_mode(0o700);
        std::fs::set_permissions(dir, owner)
    });
    made.with_context(|| format!("creating {}", dir.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tools(bytes: usize) -> NotebookTools {
        NotebookTools {
            append: "add".into(),
            replace: "change".into(),
            bytes,
        }
    }

    /// The values of guard's `zk/session/src/notebook.rs` and its tests.
    #[test]
    fn edits_are_the_proofs() {
        let edit = |text: &str, name: &str, args: &[&str]| {
            let mut text = text.to_owned();
            let args: Vec<_> = args.iter().map(|a| (*a).to_owned()).collect();
            let (ok, result) = tools(8).edit(&mut text, name, &args).unwrap();
            (text, ok, result)
        };
        let done = |text: &str| {
            let result = format!("ok: {} of 8 bytes", text.len());
            (text.to_owned(), true, result)
        };
        let refused = |text: &str, why: &str| (text.to_owned(), false, why.to_owned());
        assert_eq!(edit("", "add", &["a"]), done("a"));
        assert_eq!(edit("a", "add", &["b"]), done("a\nb"));
        assert_eq!(edit("a", "add", &[""]), refused("a", "text is empty"));
        assert_eq!(edit("a", "add", &["1234567"]), refused("a", FULL));
        assert_eq!(edit("a", "add", &["123456"]), done("a\n123456"));
        assert_eq!(edit("a b a", "change", &["b", "c"]), done("a c a"));
        assert_eq!(edit("ab", "change", &["b", ""]), done("a"));
        assert_eq!(edit("a", "change", &["a", ""]), done(""));
        for (text, old, why) in [
            ("a b a", "a", "old text is not unique"),
            ("a", "z", "old text not found"),
            ("a", "", "old text is empty"),
        ] {
            assert_eq!(edit(text, "change", &[old, "c"]), refused(text, why));
        }
        // Places that overlap count once, and the first one changes.
        assert_eq!(edit("aaa", "change", &["aa", "b"]), done("ba"));
        // Bytes count, not characters.
        assert_eq!(edit("", "add", &["ééééé"]), refused("", FULL));
        assert!(tools(8).edit(&mut String::new(), "add", &[]).is_err());
        assert!(tools(8)
            .edit(&mut String::new(), "x", &["a".into()])
            .is_err());
    }

    /// The test `the_notebook_is_that_of_the_agent` in guard's `zk/import` has the same values.
    #[test]
    fn roots_are_the_proofs() {
        assert_eq!(root(&[1; 32], ""), [0; 32]);
        let hash = "0x63941790fd26bacd763cf548bd62c8e5d5dee0e72b6a91a21b1bd765dfa7a703";
        assert_eq!(hex0x(&root(&[1; 32], "BASE=1")), hash);
        assert_ne!(hex0x(&root(&[2; 32], "BASE=1")), hash);
        let shown =
            "\n\nYour notebook (private; change it with the notebook tools):\nBASE=1\nEnd of notebook.";
        assert_eq!(block("BASE=1"), shown);
    }

    #[test]
    fn the_store_gives_the_notebook_that_the_chain_has() {
        let dir = std::env::temp_dir().join(format!("guard-notebook-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (store, account) = (NotebookStore::new(&dir), Address([0xab; 20]));
        let empty = store.open(&account, &[0; 32], 64).unwrap();
        assert_eq!((&*empty.text, empty.roots("").0), ("", [0; 32]));
        assert_eq!(empty.roots(""), ([0; 32], [0; 32]));
        assert_eq!(store.save(&account, &empty, "").unwrap(), None);

        let new = empty.roots("BASE=1").1;
        let lost = store.open(&account, &new, 64).err().unwrap().to_string();
        assert!(lost.contains("resetNotebook()"), "{lost}");
        let path = store.save(&account, &empty, "BASE=1").unwrap().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
            let folder = std::fs::metadata(path.parent().unwrap()).unwrap();
            assert_eq!(folder.permissions().mode() & 0o777, 0o700);
        }
        let next = store.open(&account, &new, 64).unwrap();
        assert_eq!(next.text, "BASE=1");
        // Unchanged: the same root, and nothing to keep. Changed: a fresh salt.
        assert_eq!(next.roots("BASE=1"), (new, new));
        assert_eq!(store.save(&account, &next, "BASE=1").unwrap(), None);
        assert_ne!(next.salt, next.salt_new);
        let again = store.open(&account, &new, 64).unwrap();
        assert_ne!(next.roots("BASE=2").1, again.roots("BASE=2").1);
        assert_eq!(next.bundle()["salt"], hex0x(&empty.salt_new));

        std::fs::write(
            &path,
            json!({"text": "BASE=2", "salt": hex0x(&[1; 32])}).to_string(),
        )
        .unwrap();
        assert!(store.open(&account, &new, 64).is_err());
        std::fs::remove_dir_all(&dir).ok();
    }
}
