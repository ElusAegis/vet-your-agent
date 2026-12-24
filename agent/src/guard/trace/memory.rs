//! The account's memory: a text whose hash is on chain, kept locally or
//! rebuilt from the contract's log.

use super::hash::mem_root;
use crate::guard::eth::{from_hex0x, hex0x, keccak256, uint_of, word_at, Address};
use crate::guard::rpc::{quantity, rpc};
use anyhow::{bail, ensure, Context, Result};
use serde_json::{json, Value};
use std::io::ErrorKind;
use std::path::PathBuf;
use tracing::{info, warn};

/// Content-addressed local memory: `<dir>/<account>/<root>.txt`. A text is
/// used only for the root the chain shows, so writing a slot's new memory
/// before its outcome lands is harmless.
#[derive(Debug, Clone)]
pub struct MemoryStore {
    dir: PathBuf,
}

impl MemoryStore {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    fn path(&self, account: &Address, root: &[u8; 32]) -> PathBuf {
        self.dir
            .join(account.to_hex())
            .join(format!("{}.txt", hex0x(root)))
    }

    /// The text for `root` if stored (and it hashes to `root`).
    pub fn load(&self, account: &Address, root: &[u8; 32]) -> Result<Option<String>> {
        if *root == [0; 32] {
            return Ok(Some(String::new()));
        }
        let p = self.path(account, root);
        let bytes = match std::fs::read(&p) {
            Ok(b) => b,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e).with_context(|| format!("reading {}", p.display())),
        };
        if mem_root(&bytes) != *root {
            warn!("{} does not hash to its root; ignoring it", p.display());
            return Ok(None);
        }
        let text = String::from_utf8(bytes);
        text.map(Some)
            .with_context(|| format!("{} is not UTF-8", p.display()))
    }

    /// Store `text` under its root; returns the path (None for the empty memory).
    pub fn save(&self, account: &Address, text: &str) -> Result<Option<PathBuf>> {
        if text.is_empty() {
            return Ok(None);
        }
        let p = self.path(account, &mem_root(text.as_bytes()));
        if let Some(d) = p.parent() {
            std::fs::create_dir_all(d).with_context(|| format!("creating {}", d.display()))?;
        }
        let tmp = p.with_extension("tmp");
        std::fs::write(&tmp, text).with_context(|| format!("writing {}", tmp.display()))?;
        std::fs::rename(&tmp, &p).with_context(|| format!("writing {}", p.display()))?;
        Ok(Some(p))
    }
}

/// Where to look for a memory that is not in the store.
#[derive(Debug, Clone, Copy)]
pub struct MemoryLog<'a> {
    pub rpc_url: &'a str,
    pub verifier: &'a Address,
    pub from_block: u64,
    pub to_block: u64,
}

/// The memory text for `root`: the local store, else the latest
/// `MemoryWritten` log (saved to the store); fails clearly otherwise.
pub async fn resolve_memory(
    log: MemoryLog<'_>,
    account: &Address,
    root: &[u8; 32],
    store: &MemoryStore,
) -> Result<String> {
    if let Some(t) = store.load(account, root)? {
        return Ok(t);
    }
    info!(
        "  memory root {} not in the local store {}: rebuilding it from MemoryWritten logs",
        hex0x(root),
        store.dir.display()
    );
    let blocks = format!("blocks {}..={}", log.from_block, log.to_block);
    match log.latest(account).await? {
        Some((log_root, bytes)) if log_root == *root && mem_root(&bytes) == *root => {
            let text = String::from_utf8(bytes)
                .context("the memory in the latest MemoryWritten log is not UTF-8")?;
            store.save(account, &text)?;
            Ok(text)
        }
        Some((log_root, _)) => bail!(
            "memoryRoot(account) is {} but the latest MemoryWritten log ({blocks}) has root {} \
             (every write, the root's setMemory reset included, is logged, so this should not happen: is the RPC's \
             log index complete?); put the memory text in {} or reset the memory with setMemory",
            hex0x(root),
            hex0x(&log_root),
            store.path(account, root).display()
        ),
        None => bail!(
            "memoryRoot(account) is {} but there is no MemoryWritten log for the account in {blocks} \
             and no local copy ({}); set [guard] trace_logs_from_block or restore the memory text",
            hex0x(root),
            store.path(account, root).display()
        ),
    }
}

impl MemoryLog<'_> {
    /// The latest `MemoryWritten(account, ..)`: `(root, bytes)`.
    async fn latest(&self, account: &Address) -> Result<Option<([u8; 32], Vec<u8>)>> {
        let topic = keccak256(b"MemoryWritten(address,uint64,bytes32,bytes)");
        let filter = json!([{
            "address": self.verifier.to_hex(),
            "topics": [hex0x(&topic), hex0x(&account.word())],
            "fromBlock": format!("{:#x}", self.from_block),
            "toBlock": format!("{:#x}", self.to_block),
        }]);
        let logs = rpc(self.rpc_url, "eth_getLogs", filter)
            .await
            .context("eth_getLogs MemoryWritten")?;
        let last = logs
            .as_array()
            .context("eth_getLogs: not an array")?
            .iter()
            .filter(|l| l["removed"] != Value::Bool(true))
            .max_by_key(|l| (quantity(&l["blockNumber"]), quantity(&l["logIndex"])));
        let Some(last) = last else { return Ok(None) };
        let data = from_hex0x(last["data"].as_str().context("log data")?)?;
        decode_memory_written(&data).map(Some)
    }
}

/// `(root, memoryBytes)` from a `MemoryWritten` log's data.
fn decode_memory_written(data: &[u8]) -> Result<([u8; 32], Vec<u8>)> {
    let size = |w: [u8; 32]| uint_of(&w, 32).map(|v| v as usize);
    let offset = size(word_at(data, 1)?)?;
    ensure!(offset % 32 == 0, "MemoryWritten: bad offset");
    let length = size(word_at(data, offset / 32)?)?;
    let bytes = data.get(offset + 32..offset + 32 + length);
    let bytes = bytes.context("MemoryWritten: data too short")?;
    Ok((word_at(data, 0)?, bytes.to_vec()))
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::guard::eth::u128_word;

    /// The data of a `MemoryWritten` log.
    pub fn memory_written(text: &[u8]) -> Vec<u8> {
        let head = [
            mem_root(text),
            u128_word(0x40),
            u128_word(text.len() as u128),
        ];
        let mut data = [&head.concat(), text].concat();
        data.resize(data.len().next_multiple_of(32), 0);
        data
    }

    #[test]
    fn decodes_the_log() {
        let data = memory_written(b"abc");
        let (root, text) = decode_memory_written(&data).unwrap();
        assert_eq!((root, &*text), (mem_root(b"abc"), &b"abc"[..]));
        for cut in [0, 31, 64, 95, 98] {
            assert!(decode_memory_written(&data[..cut]).is_err(), "{cut}");
        }
    }

    #[test]
    fn memory_store_is_content_addressed() {
        let dir = std::env::temp_dir().join(format!("guard-mem-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = MemoryStore::new(&dir);
        let acct = Address([0xab; 20]);
        assert_eq!(store.load(&acct, &[0; 32]).unwrap().as_deref(), Some(""));
        let root = mem_root(b"hello");
        assert_eq!(store.load(&acct, &root).unwrap(), None);
        store.save(&acct, "hello").unwrap();
        assert_eq!(store.load(&acct, &root).unwrap().as_deref(), Some("hello"));
        // A tampered file is ignored.
        std::fs::write(store.path(&acct, &root), "hellO").unwrap();
        assert_eq!(store.load(&acct, &root).unwrap(), None);
        assert_eq!(store.save(&acct, "").unwrap(), None);
        std::fs::remove_dir_all(&dir).ok();
    }
}
