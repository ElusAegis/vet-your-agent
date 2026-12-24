//! GUARD session label v1.4: the notary's optional client random replay
//! cache (`notary --replay-cache <file>`).
//!
//! In v1.4 the prover fixes the TLS client random itself (from a drand round
//! and the witnesses' acks, guard `docs/session-witness-v4.md`); the notary
//! runs the plain TLSNotary protocol and needs no GUARD logic. The one
//! optional policy is this one: never take part in two MPC-TLS sessions with
//! the same client random. It runs inside MPC-TLS (vendored tlsn patch,
//! `ClientRandomCheck`) as soon as the prover sends its client random, before
//! the ClientHello reaches the server, so a refused session has sent nothing
//! to the server and learned nothing from it. Every accepted client random
//! is appended to the file and fsync'ed BEFORE the session goes on, so a
//! crash or restart cannot forget it (the file is reloaded on start; one
//! process per file, `flock`).
//!
//! The cache narrows the trust in the notary to "never notarise the same
//! client random twice"; it cannot be used to choose which acks a session
//! uses (the notary never sees the acks, only their hash inside the random).
//!
//! **Host authorisation and receipts.** With the cache every session must
//! start with a `GRD4` preamble: the client random's preimage and the host's
//! EIP-712 `HostUse(bytes32 clientRandom, address notary)` signature
//! ([`super::session_label::client_acks::HostUse`]). The notary recomputes the
//! client random, checks that the host in the preimage signed it for THIS
//! notary (its own address; no chain, no GUARD policy) and accepts no other
//! client random in the session. So nobody without the host key can use (and
//! burn) a host's client random, however it learnt the acks, and a `HostUse`
//! the host gave another notary is refused here. The cache records the
//! client random when MPC-TLS receives it (before the ClientHello reaches the
//! server). The receipt `ClientRandomUsed(clientRandom, host, usedAt)` is
//! signed LATER: right before the notary first helps the prover learn server
//! data after the handshake (vendored tlsn patch, `ServerDataHook`: the first
//! online decryption of a server record after the Finished, or the server
//! key's reveal at the close), appended to the cache (one fsync), sent to the
//! prover after the session (before the attestation) and served on the
//! receipt feed: the evidence that the HOST ran the attempt up to the reply
//! (guard `reportAbandonedUse`). A session that fails before any reply has
//! a cache line (it cannot be retried) but no receipt (its abandon is free).
//! The extra notary duty: keep the receipts as long as the cache, and
//! publish them.
//!
//! Wire (prover -> notary, before the tlsn session): `"GRD4" || u32_be(len)
//! || HostUse JSON`; notary -> prover: one JSON line `{"ok":true}` or
//! `{"ok":false,"error":..}`. After the session, notary -> prover:
//! `u32_be(len) || receipt JSON` (len 0: none), then the attestation.
//! Without `GRD4` (and without the cache) the stream is plain TLSNotary.
//!
//! Growth: about 65 bytes per anonymous session and 700 per receipt line, all kept in memory and on disk (about 6.5 MB
//! per 100,000 anonymous sessions, 70 MB with receipts). An entry older than the attesters'
//! `--max-session-age` plus a margin (an hour, say) can no longer yield an
//! accepted outcome, so the file may be pruned OFFLINE (notary stopped) by
//! dropping its oldest lines; online pruning is not implemented (it would
//! need timestamps per line and a rewrite under the lock).

use super::session_label::client_acks::{ClientRandomReceipt, HostUse};
use super::session_label::{unix_now, SessionSigner};
use anyhow::{bail, Context, Result};
use futures::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use std::collections::HashMap;
use std::fs::{File, OpenOptions, TryLockError};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Mutex;
use std::task::{Context as TaskContext, Poll};

/// Text of a refusal (the prover sees it as an MPC-TLS handshake error).
pub const REPLAYED: &str = "client random already used (notary replay cache)";
/// Magic of the host-use preamble.
pub const HOST_USE_MAGIC: &[u8; 4] = b"GRD4";
/// Largest preamble body and receipt.
pub const HOST_USE_MAX_BYTES: usize = 8192;
/// Refusal prefix of a missing or invalid `HostUse`.
pub const HOST_USE_REFUSED: &str = "host use refused";

type LabelKey = (u64, [u8; 20], u64);

struct Inner {
    file: File,
    /// Every accepted client random, with its receipt if it had one.
    seen: HashMap<[u8; 32], Option<ClientRandomReceipt>>,
    by_label: HashMap<LabelKey, Vec<[u8; 32]>>,
    poisoned: bool,
}

/// The persisted set of client randoms this notary has taken part in.
pub struct ReplayCache {
    path: PathBuf,
    inner: Mutex<Inner>,
}

impl ReplayCache {
    /// Open (or create) the cache file, lock it and load it. A line is a
    /// lowercase hex client random, optionally followed by a space and its
    /// receipt (compact JSON); a torn last line is dropped.
    pub fn open(path: &Path) -> Result<Self> {
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .append(true)
            .open(path)
            .with_context(|| format!("opening replay cache {}", path.display()))?;
        match file.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => bail!(
                "replay cache {} is locked by another process (one notary per cache)",
                path.display()
            ),
            Err(TryLockError::Error(e)) => {
                return Err(e).with_context(|| format!("locking {}", path.display()))
            }
        }
        let mut seen = HashMap::new();
        let mut by_label: HashMap<LabelKey, Vec<[u8; 32]>> = HashMap::new();
        let mut keep = 0u64;
        let mut reader = BufReader::new(&file);
        let mut line = String::new();
        loop {
            line.clear();
            let n = reader.read_line(&mut line)?;
            if n == 0 || !line.ends_with('\n') {
                break;
            }
            keep += n as u64;
            let t = line.trim();
            if t.is_empty() {
                continue;
            }
            let (h, rest) = t.split_once(' ').unwrap_or((t, ""));
            let b = hex::decode(h.trim_start_matches("0x"))
                .with_context(|| format!("{}: malformed line {t:?}", path.display()))?;
            let cr: [u8; 32] = b
                .try_into()
                .map_err(|_| anyhow::anyhow!("{}: not 32 bytes: {t:?}", path.display()))?;
            // A client random is recorded when it is accepted (a bare line)
            // and its receipt appended later (a second line with it).
            let receipt = match rest.trim() {
                "" => None,
                j => {
                    let r: ClientRandomReceipt = serde_json::from_str(j)
                        .with_context(|| format!("{}: malformed receipt {j:?}", path.display()))?;
                    if r.client_random != cr {
                        bail!("{}: receipt for another client random", path.display());
                    }
                    Some(r)
                }
            };
            match (seen.get(&cr), receipt) {
                (Some(Some(_)), Some(_)) => {
                    bail!("{}: two receipts for 0x{}", path.display(), hex::encode(cr))
                }
                (Some(_), None) => {}
                (_, Some(r)) => {
                    by_label.entry(r.label().key()).or_default().push(cr);
                    seen.insert(cr, Some(r));
                }
                (None, None) => {
                    seen.insert(cr, None);
                }
            }
        }
        drop(reader);
        if file.metadata()?.len() > keep {
            file.set_len(keep)?;
            file.sync_data()?;
        }
        Ok(Self {
            path: path.to_path_buf(),
            inner: Mutex::new(Inner {
                file,
                seen,
                by_label,
                poisoned: false,
            }),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn len(&self) -> usize {
        self.lock().seen.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Whether `cr` was accepted before (the early refusal of a preamble).
    pub fn contains(&self, cr: &[u8; 32]) -> bool {
        self.lock().seen.contains_key(cr)
    }

    /// The receipt of `cr`, if it was accepted with one.
    pub fn receipt(&self, cr: &[u8; 32]) -> Option<ClientRandomReceipt> {
        self.lock().seen.get(cr).cloned().flatten()
    }

    /// Every receipt for a label (the receipt feed), oldest first.
    pub fn receipts_for(&self, key: LabelKey) -> Vec<ClientRandomReceipt> {
        let g = self.lock();
        g.by_label
            .get(&key)
            .into_iter()
            .flatten()
            .filter_map(|cr| g.seen.get(cr).cloned().flatten())
            .collect()
    }

    /// Run `f` (blocking: lock + fsync) from async code (the MPC-TLS
    /// follower's synchronous callback): on a multi-threaded tokio runtime
    /// under `block_in_place`, so the worker's other tasks (other sessions'
    /// MPC traffic) move to another thread meanwhile.
    pub fn blocking<T>(f: impl FnOnce() -> T) -> T {
        use tokio::runtime::{Handle, RuntimeFlavor};
        match Handle::try_current() {
            Ok(h) if h.runtime_flavor() == RuntimeFlavor::MultiThread => {
                tokio::task::block_in_place(f)
            }
            _ => f(),
        }
    }

    /// [`Self::check_and_insert`] under [`Self::blocking`].
    pub fn check_in_async(&self, cr: &[u8; 32]) -> std::result::Result<(), String> {
        Self::blocking(|| self.check_and_insert(cr))
    }

    /// Refuse a client random seen before; otherwise record it (fsync'ed)
    /// and accept. Check and insert are one step under the lock, so two
    /// concurrent sessions with one client random cannot both pass.
    pub fn check_and_insert(&self, cr: &[u8; 32]) -> std::result::Result<(), String> {
        self.record(cr)
    }

    /// Sign (`sign(usedAt)`) and store (appended, one fsync) the receipt of a
    /// client random this cache accepted earlier in the session and has no
    /// receipt for yet (the server data hook: the session reached the reply).
    pub fn add_receipt(
        &self,
        cr: &[u8; 32],
        sign: impl FnOnce(u64) -> Result<ClientRandomReceipt>,
    ) -> std::result::Result<ClientRandomReceipt, String> {
        let mut g = self.lock();
        if g.poisoned {
            return Err("replay cache disabled after a write failure; restart the notary".into());
        }
        match g.seen.get(cr) {
            None => {
                return Err(format!(
                    "0x{} was not accepted by this cache",
                    hex::encode(cr)
                ))
            }
            Some(Some(_)) => return Err(format!("0x{} already has a receipt", hex::encode(cr))),
            Some(None) => {}
        }
        let r = sign(unix_now()).map_err(|e| format!("signing the receipt: {e:#}"))?;
        if &r.client_random != cr {
            return Err("receipt for another client random".into());
        }
        Self::append(
            &mut g,
            format!(
                "{} {}\n",
                hex::encode(cr),
                serde_json::to_string(&r).map_err(|e| e.to_string())?
            ),
        )?;
        g.by_label.entry(r.label().key()).or_default().push(*cr);
        g.seen.insert(*cr, Some(r.clone()));
        Ok(r)
    }

    fn append(g: &mut Inner, line: String) -> std::result::Result<(), String> {
        if let Err(e) = g
            .file
            .write_all(line.as_bytes())
            .and_then(|_| g.file.sync_data())
        {
            g.poisoned = true;
            return Err(format!("replay cache write failed: {e}"));
        }
        Ok(())
    }

    fn record(&self, cr: &[u8; 32]) -> std::result::Result<(), String> {
        let mut g = self.lock();
        if g.poisoned {
            return Err("replay cache disabled after a write failure; restart the notary".into());
        }
        if g.seen.contains_key(cr) {
            return Err(format!("{REPLAYED}: 0x{}", hex::encode(cr)));
        }
        Self::append(&mut g, format!("{}\n", hex::encode(cr)))?;
        g.seen.insert(*cr, None);
        Ok(())
    }
}

/// A verified `GRD4` preamble: the host's authorisation and the client random
/// it fixes, and the notary key that signs receipts.
pub struct HostUseSession {
    pub host_use: HostUse,
    pub client_random: [u8; 32],
}

impl HostUseSession {
    /// Check `u` (host signature over the recomputed client random, for this
    /// notary's address `notary`) and, with a cache, that the client random
    /// is new (early refusal; the binding check is the one inside MPC-TLS).
    pub fn verify(u: HostUse, cache: Option<&ReplayCache>, notary: &[u8; 20]) -> Result<Self> {
        let cr = u.verify().context(HOST_USE_REFUSED)?;
        if &u.notary != notary {
            bail!(
                "{HOST_USE_REFUSED}: the HostUse is for notary 0x{}, this notary is 0x{}",
                hex::encode(u.notary),
                hex::encode(notary)
            );
        }
        if cache.is_some_and(|c| c.contains(&cr)) {
            bail!("{REPLAYED}: 0x{}", hex::encode(cr));
        }
        Ok(Self {
            host_use: u,
            client_random: cr,
        })
    }

    /// The receipt signer for the session (the notary's attestation key).
    pub fn sign_receipt(
        &self,
        signer: &SessionSigner,
        used_at: u64,
    ) -> Result<ClientRandomReceipt> {
        ClientRandomReceipt::sign(&self.host_use, used_at, signer)
    }
}

/// Prover: send the `GRD4` preamble and wait for the notary's answer.
pub async fn send_host_use<S: AsyncRead + AsyncWrite + Unpin>(
    io: &mut S,
    u: &HostUse,
) -> Result<()> {
    let body = serde_json::to_vec(u)?;
    let mut msg = Vec::with_capacity(8 + body.len());
    msg.extend_from_slice(HOST_USE_MAGIC);
    msg.extend_from_slice(&(body.len() as u32).to_be_bytes());
    msg.extend_from_slice(&body);
    io.write_all(&msg).await?;
    io.flush().await?;
    let mut line = Vec::new();
    let mut b = [0u8; 1];
    loop {
        if io.read(&mut b).await? == 0 {
            bail!("the notary closed the connection after the host-use preamble");
        }
        if b[0] == b'\n' {
            break;
        }
        line.push(b[0]);
        if line.len() > HOST_USE_MAX_BYTES {
            bail!("the notary's answer to the host-use preamble is too long");
        }
    }
    let v: serde_json::Value =
        serde_json::from_slice(&line).context("the notary's answer to the host-use preamble")?;
    if v["ok"].as_bool() != Some(true) {
        bail!(
            "notary refused the client random: {}",
            v["error"].as_str().unwrap_or("no reason given")
        );
    }
    Ok(())
}

/// Notary: before the tlsn session, read four bytes. `GRD4`: read the
/// preamble, verify it ([`HostUseSession::verify`]) and answer it (an error
/// is answered, then returned). Anything else is the start of a plain tlsn
/// session, given back in front of the stream; refused if the notary keeps a
/// replay cache (every session needs the host's `HostUse` then, or anyone
/// holding released acks could burn the host's client random).
pub async fn accept_host_use<S: AsyncRead + AsyncWrite + Unpin>(
    mut io: S,
    cache: Option<&ReplayCache>,
    notary: &[u8; 20],
) -> Result<(Prefixed<S>, Option<std::sync::Arc<HostUseSession>>)> {
    let mut magic = [0u8; 4];
    io.read_exact(&mut magic).await?;
    if &magic != HOST_USE_MAGIC {
        if cache.is_some() {
            bail!(
                "{HOST_USE_REFUSED}: this notary keeps a replay cache; a session must start with the host's \
                 HostUse (GRD4 preamble)"
            );
        }
        return Ok((Prefixed::new(magic.to_vec(), io), None));
    }
    let res = match read_host_use(&mut io).await {
        Ok(u) => HostUseSession::verify(u, cache, notary),
        Err(e) => Err(e),
    };
    match res {
        Ok(s) => {
            answer_host_use(&mut io, Ok(())).await?;
            Ok((Prefixed::new(Vec::new(), io), Some(std::sync::Arc::new(s))))
        }
        Err(e) => {
            let _ = answer_host_use(&mut io, Err(format!("{e:#}"))).await;
            Err(e)
        }
    }
}

/// Notary: read the rest of a `GRD4` preamble (after the magic).
pub async fn read_host_use<S: AsyncRead + Unpin>(io: &mut S) -> Result<HostUse> {
    let mut len = [0u8; 4];
    io.read_exact(&mut len).await?;
    let len = u32::from_be_bytes(len) as usize;
    if len > HOST_USE_MAX_BYTES {
        bail!("{HOST_USE_REFUSED}: preamble of {len} bytes");
    }
    let mut body = vec![0u8; len];
    io.read_exact(&mut body).await?;
    serde_json::from_slice(&body).context(HOST_USE_REFUSED)
}

/// Notary: answer a `GRD4` preamble.
pub async fn answer_host_use<S: AsyncWrite + Unpin>(
    io: &mut S,
    res: std::result::Result<(), String>,
) -> Result<()> {
    let v = match res {
        Ok(()) => serde_json::json!({"ok": true}),
        Err(e) => serde_json::json!({"ok": false, "error": e}),
    };
    let mut b = serde_json::to_vec(&v)?;
    b.push(b'\n');
    io.write_all(&b).await?;
    io.flush().await?;
    Ok(())
}

/// Notary: the receipt trailer (`u32_be(len) || JSON`, len 0 = none).
pub fn receipt_trailer(r: Option<&ClientRandomReceipt>) -> Result<Vec<u8>> {
    let body = match r {
        Some(r) => serde_json::to_vec(r)?,
        None => Vec::new(),
    };
    let mut out = (body.len() as u32).to_be_bytes().to_vec();
    out.extend_from_slice(&body);
    Ok(out)
}

/// Prover: split the receipt trailer off the notary's final bytes.
pub fn split_receipt_trailer(b: &[u8]) -> Result<(Option<ClientRandomReceipt>, &[u8])> {
    anyhow::ensure!(b.len() >= 4, "notary reply without the receipt trailer");
    let len = u32::from_be_bytes(b[..4].try_into().expect("4 bytes")) as usize;
    anyhow::ensure!(
        len <= HOST_USE_MAX_BYTES && b.len() >= 4 + len,
        "malformed receipt trailer"
    );
    let r = match len {
        0 => None,
        _ => Some(serde_json::from_slice(&b[4..4 + len]).context("the notary's receipt")?),
    };
    Ok((r, &b[4 + len..]))
}

/// A stream with bytes already read from it put back in front (the notary
/// peeks four bytes for the `GRD4` magic).
pub struct Prefixed<S> {
    prefix: Vec<u8>,
    pos: usize,
    inner: S,
}

impl<S> Prefixed<S> {
    pub fn new(prefix: Vec<u8>, inner: S) -> Self {
        Self {
            prefix,
            pos: 0,
            inner,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Prefixed<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut [u8],
    ) -> Poll<std::io::Result<usize>> {
        if self.pos < self.prefix.len() {
            let n = buf.len().min(self.prefix.len() - self.pos);
            buf[..n].copy_from_slice(&self.prefix[self.pos..self.pos + n]);
            self.pos += n;
            return Poll::Ready(Ok(n));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Prefixed<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_close(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tlsn::session_label::client_acks::{host_use_digest, ClientAckBundle};
    use crate::tlsn::session_label::hex0x;

    fn tmp(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("replay-cache-{name}-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("cache.txt");
        let _ = std::fs::remove_file(&path);
        path
    }

    #[test]
    fn refuses_a_repeat_and_survives_a_restart() {
        let path = tmp("repeat");
        {
            let c = ReplayCache::open(&path).unwrap();
            assert!(c.check_and_insert(&[1; 32]).is_ok());
            assert!(c.check_and_insert(&[2; 32]).is_ok());
            let e = c.check_and_insert(&[1; 32]).unwrap_err();
            assert!(e.contains(REPLAYED), "{e}");
            // A second process on the same file is refused.
            assert!(ReplayCache::open(&path).is_err());
        }
        // Torn last line: dropped on reload.
        std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap()
            .write_all(b"abcd")
            .unwrap();
        let c = ReplayCache::open(&path).unwrap();
        assert_eq!(c.len(), 2);
        assert!(c.check_and_insert(&[2; 32]).is_err());
        assert!(c.check_and_insert(&[3; 32]).is_ok());
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    fn vector() -> (ClientAckBundle, SessionSigner, SessionSigner) {
        let b = crate::tlsn::session_label::client_acks::tests::vector_bundle();
        let host = SessionSigner::new(&[0x48; 32]).unwrap();
        let notary = SessionSigner::new(&[0x4e; 32]).unwrap();
        (b, host, notary)
    }

    /// Same values as guard `test/ClientAcks.t.sol` (`test_ClientAckVector`)
    /// and guard-attester `client_acks::tests::receipt_vector`.
    #[test]
    fn receipt_vector() {
        let (b, host, notary) = vector();
        let hu = host_use_digest(31337, &b.client_random, &notary.address);
        assert_eq!(
            hex0x(&hu),
            "0xe0d1d191a536f9724b459a18a3d67143c03265ad49ec4755571ffbe35e448baf"
        );
        let u = HostUse::sign(&b, &host, notary.address).unwrap();
        assert_eq!(u.signature, "0x55bd323fe655f058db3589ad705d176f126d30da197f608f412cd6923dce09354bb83f75aa28c722920789b29b49591c0a138f2fa4e2f80dd9c6f14a6ccba1211b");
        let s = HostUseSession::verify(u, None, &notary.address).unwrap();
        assert_eq!(s.client_random, b.client_random);
        let r = s.sign_receipt(&notary, 1_766_000_002).unwrap();
        assert_eq!(
            hex0x(&r.digest()),
            "0x7c654e1caf9f3c32e2a82ce5c9c1dd7e1b20e5f12556538f1e43b7732a611e86"
        );
        assert_eq!(r.signature, "0x3f5ed35039cdcbb000837028f0a78ef020a2d7262ec34820118a716621dbe6062949d7db5f6b7349b5870e2559881940e3d19d982682a105a6574cd71514d4121c");
        r.verify().unwrap();
    }

    /// A front-runner holding the (released) bundle but not the host key:
    /// its HostUse is refused, and claiming another host changes the client
    /// random.
    #[test]
    fn front_runner_without_the_host_key_is_refused() {
        let (b, _, notary) = vector();
        let thief = SessionSigner::new(&[0x66; 32]).unwrap();
        let u = HostUse::sign(&b, &thief, notary.address).unwrap();
        let e = HostUseSession::verify(u.clone(), None, &notary.address)
            .err()
            .unwrap();
        assert!(format!("{e:#}").contains(HOST_USE_REFUSED), "{e:#}");
        let mut v = u;
        v.host = thief.address;
        v.signature = hex0x(
            &thief
                .sign_digest(&host_use_digest(31337, &v.client_random(), &notary.address))
                .unwrap(),
        );
        let s = HostUseSession::verify(v, None, &notary.address).unwrap();
        assert_ne!(s.client_random, b.client_random);
    }

    /// Round 3 #2: a HostUse the host signed for another notary (leaked from a
    /// session there) is refused here, and no receipt can be made from it.
    #[test]
    fn host_use_for_another_notary_is_refused() {
        let (b, host, notary) = vector();
        let other = SessionSigner::new(&[0x4f; 32]).unwrap();
        let u = HostUse::sign(&b, &host, other.address).unwrap();
        let e = HostUseSession::verify(u.clone(), None, &notary.address)
            .err()
            .unwrap();
        assert!(format!("{e:#}").contains("is for notary"), "{e:#}");
        assert!(ClientRandomReceipt::sign(&u, 5, &notary).is_err());
    }

    /// Round 3 #3: the cache records the client random when MPC-TLS receives
    /// it (a repeat is refused from then on) but the receipt only comes with
    /// `add_receipt` (the server data hook); both survive a restart.
    #[test]
    fn receipts_are_added_later_and_persisted() {
        let path = tmp("receipts");
        let (b, host, notary) = vector();
        let s = HostUseSession::verify(
            HostUse::sign(&b, &host, notary.address).unwrap(),
            None,
            &notary.address,
        )
        .unwrap();
        let other = [9u8; 32];
        {
            let c = ReplayCache::open(&path).unwrap();
            // No receipt for a client random the cache never accepted.
            assert!(c
                .add_receipt(&s.client_random, |t| s.sign_receipt(&notary, t))
                .is_err());
            c.check_and_insert(&s.client_random).unwrap();
            c.check_and_insert(&other).unwrap();
            assert_eq!(
                c.receipt(&s.client_random),
                None,
                "accepted, no receipt yet"
            );
            let e = c.check_and_insert(&s.client_random).unwrap_err();
            assert!(e.contains(REPLAYED), "{e}");
            assert!(HostUseSession::verify(s.host_use.clone(), Some(&c), &notary.address).is_err());
            let r = c
                .add_receipt(&s.client_random, |t| s.sign_receipt(&notary, t))
                .unwrap();
            r.verify().unwrap();
            assert!(c
                .add_receipt(&s.client_random, |t| s.sign_receipt(&notary, t))
                .is_err());
        }
        let c = ReplayCache::open(&path).unwrap();
        let r = c.receipt(&b.client_random).unwrap();
        r.verify().unwrap();
        assert!(c.contains(&other) && c.receipt(&other).is_none());
        assert_eq!(c.len(), 2);
        assert_eq!(c.receipts_for(b.request.label().key()), vec![r]);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn trailer_round_trip() {
        let (b, host, notary) = vector();
        let s = HostUseSession::verify(
            HostUse::sign(&b, &host, notary.address).unwrap(),
            None,
            &notary.address,
        )
        .unwrap();
        let r = s.sign_receipt(&notary, 5).unwrap();
        let mut t = receipt_trailer(Some(&r)).unwrap();
        t.extend_from_slice(b"ATT");
        let (got, rest) = split_receipt_trailer(&t).unwrap();
        assert_eq!(got, Some(r));
        assert_eq!(rest, b"ATT");
        let t = receipt_trailer(None).unwrap();
        assert_eq!(split_receipt_trailer(&t).unwrap().0, None);
    }
}
