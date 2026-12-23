//! A notary for commit-first sessions (guard `docs/SESSIONS.md`), built on
//! the unmodified TLSNotary release, with no GUARD code at all: the notary of
//! tlsn's `attestation` example behind a TCP listener. The host talks to it
//! as to any notary (`notary_type = "remote_non_tls"`).
//!
//! Wire protocol: the tlsn session, then the attestation request until the
//! prover closes its side, then the attestation (both bincode).

use anyhow::{bail, Context, Result};
use clap::Parser;
use futures::{AsyncReadExt, AsyncWriteExt};
use k256::{pkcs8::DecodePrivateKey, SecretKey};
use std::{path::PathBuf, sync::Arc, time::Duration};
use tlsn::attestation::request::Request as AttestationRequest;
use tlsn::attestation::signing::SignatureAlgId;
use tlsn::attestation::{Attestation, AttestationConfig, CryptoProvider};
use tlsn::config::verifier::VerifierConfig;
use tlsn::connection::{CertBinding, ConnectionInfo, TranscriptLength};
use tlsn::transcript::{ContentType, Record};
use tlsn::verifier::{VerifierCommitStart, VerifierOutput};
use tlsn::webpki::{CertificateDer, RootCertStore};
use tlsn::{Session, SessionConfig};
use tokio::net::{TcpListener, TcpStream};
use tokio_util::compat::TokioAsyncReadCompatExt;

/// A slow notary holds up to about 2350 streams at once.
const MAX_STREAMS: usize = 3072;
const SESSION_TIMEOUT: Duration = Duration::from_secs(600);

#[derive(Parser)]
#[command(about = "TLSNotary notary, unmodified release")]
struct Args {
    /// Address to listen on; port 0 picks a free one (printed at start)
    #[arg(long, default_value = "127.0.0.1:7048")]
    listen: String,
    /// PKCS#8 PEM secp256k1 key; attestations are signed with keccak256
    /// (`secp256k1eth`)
    #[arg(long, env = "NOTARY_SIGNING_KEY")]
    signing_key: PathBuf,
    /// Largest request and response, in bytes
    #[arg(long, default_value_t = 64 * 1024)]
    max_bytes: usize,
    /// PEM with more root CAs for the server certificate (local tests)
    #[arg(long, env = "TLSN_EXTRA_ROOT_CA")]
    extra_root_ca: Option<PathBuf>,
}

struct Notary {
    key: [u8; 32],
    roots: RootCertStore,
    max_bytes: usize,
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    let pem = std::fs::read_to_string(&args.signing_key)
        .with_context(|| format!("reading {}", args.signing_key.display()))?;
    let key = SecretKey::from_pkcs8_pem(&pem).context("the signing key is not PKCS#8 PEM")?;
    let mut roots = RootCertStore::mozilla();
    if let Some(path) = args.extra_root_ca {
        let pem = std::fs::read(&path).with_context(|| format!("reading {}", path.display()))?;
        for cert in rustls_pemfile::certs(&mut pem.as_slice()) {
            roots.roots.push(CertificateDer(cert?.to_vec()));
        }
    }
    let notary = Arc::new(Notary {
        key: key.to_bytes().into(),
        roots,
        max_bytes: args.max_bytes,
    });

    let listener = TcpListener::bind(&args.listen).await?;
    println!("listening on {}", listener.local_addr()?);
    loop {
        let (socket, peer) = listener.accept().await?;
        let notary = notary.clone();
        tokio::spawn(async move {
            match tokio::time::timeout(SESSION_TIMEOUT, notary.notarize(socket)).await {
                Ok(Ok(())) => println!("{peer}: attestation issued"),
                Ok(Err(e)) => eprintln!("{peer}: {e:#}"),
                Err(_) => eprintln!("{peer}: the session took too long"),
            }
        });
    }
}

impl Notary {
    async fn notarize(&self, socket: TcpStream) -> Result<()> {
        socket.set_nodelay(true)?;
        let config = SessionConfig::builder()
            .max_num_streams(MAX_STREAMS)
            .build()?;
        let (driver, mut handle) = Session::new_with_config(socket.compat(), config).split();
        let driver = tokio::spawn(driver);

        let config = VerifierConfig::builder()
            .root_store(self.roots.clone())
            .build()?;
        let verifier = match handle.new_verifier(config)?.commit().await? {
            VerifierCommitStart::Mpc(verifier) => {
                let config = verifier.config();
                if config.max_sent_data().max(config.max_recv_data()) > self.max_bytes {
                    verifier.reject(Some("more bytes than allowed")).await?;
                    bail!("refused: more than {} bytes", self.max_bytes);
                }
                verifier.accept().await?.run().await?
            }
            VerifierCommitStart::Proxy(verifier) => {
                verifier.reject(Some("expecting to use MPC-TLS")).await?;
                bail!("refused: not MPC-TLS");
            }
        };
        let (output, verifier) = verifier.verify().await?.accept().await?;
        let VerifierOutput {
            transcript_commitments,
            ..
        } = output;
        let transcript = verifier.tls_transcript().clone();
        verifier.close().await?;
        handle.close();
        let mut socket = driver.await??;

        let mut request = Vec::new();
        socket.read_to_end(&mut request).await?;
        let request: AttestationRequest = bincode::deserialize(&request)?;

        let CertBinding::V1_2(binding) = transcript.certificate_binding() else {
            bail!("unsupported TLS certificate binding");
        };
        let config = AttestationConfig::builder()
            .supported_signature_algs([SignatureAlgId::SECP256K1ETH])
            .build()?;
        let mut builder = Attestation::builder(&config).accept_request(request)?;
        builder
            .connection_info(ConnectionInfo {
                time: transcript.time(),
                version: transcript.version(),
                transcript_length: TranscriptLength {
                    sent: data_len(transcript.sent()),
                    received: data_len(transcript.recv()),
                },
            })
            .server_ephemeral_key(binding.server_ephemeral_key.clone())
            .transcript_commitments(transcript_commitments);
        let mut provider = CryptoProvider::default();
        provider.signer.set_secp256k1eth(&self.key)?;
        let attestation = builder.build(&provider)?;

        socket.write_all(&bincode::serialize(&attestation)?).await?;
        socket.close().await?;
        Ok(())
    }
}

fn data_len(records: &[Record]) -> u32 {
    records
        .iter()
        .filter(|r| r.typ == ContentType::ApplicationData)
        .map(|r| r.ciphertext.len() as u32)
        .sum()
}
