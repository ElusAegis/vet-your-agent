# GUARD patch of tlsn v0.1.0-beta.1 (session label v1.2, spec section I)

`vendor/tlsn` and `vendor/tlsn-mpc-tls` are the crates `tlsn` and `tlsn-mpc-tls` of
<https://github.com/tlsnotary/tlsn> at tag `v0.1.0-beta.1` (commit `40a069565a2e`), substituted for
the git originals with `[patch."https://github.com/tlsnotary/tlsn"]` in the workspace `Cargo.toml`.
Every other tlsn crate (tlsn-core, tlsn-attestation, ...) is the unmodified git dependency.

## Why

Session label v1.2 makes the notary's admission entropy part of the TLS handshake. The notary admits a
GUARD session, takes the latest drand round R and a fresh 32-byte nonce N and derives

    client_random = sha256("GUARD-TLS-CR-v1" || u64_be(R) || sig_R || N || abi.encode(chainId, account, slot, host, startedAt))

It publishes R, N and client_random (session log, feed, GRD1 reply) before the handshake. The prover must
send exactly this value as its ClientHello random, and the notary, as the MPC-TLS follower, refuses the
session if the leader's client random is anything else. In TLS 1.2 the server signs client_random in
ServerKeyExchange, and the attestation's server identity proof (`CertBindingV1_2 { client_random, .. }`)
is checked by stock `tlsn-attestation`: any verifier can recompute client_random and learn that the
connection began after drand round R was published, without trusting the notary's clock.

Stock tlsn draws the client random inside `MpcTlsLeader::alloc()` (`Random::new()`), and the follower
takes whatever the leader sends in `Message::SetClientRandom`. Neither can be set from outside.

## What changed (`guard-patch.diff`, src only; regenerate with `diff -ru upstream/crates/{mpc-tls,tlsn}/src vendor/...`)

`tlsn-mpc-tls` (src only):
- `Config` gains `client_random: Option<[u8; 32]>` (builder setter `client_random([u8; 32])`, default None).
- `MpcTlsLeader::alloc()`: uses the configured client random if set, else `Random::new()` as before.
- `MpcTlsFollower::run()`: on `SetClientRandom`, if a client random is configured and differs, fails with
  `MpcTlsError` (handshake) `"client random mismatch: the leader sent <hex>, the follower expects <hex>"`.

`tlsn` (src only):
- `Prover::commit_with_client_random(config, client_random)` next to `commit(config)` (which is unchanged).
- `Verifier<CommitStart<_>>::accept_with_client_random(client_random)` next to `accept()` (unchanged).
- `ProverDeps::new`, `VerifierDeps::new`, `ProverMpcDeps::new`, `VerifierMpcDeps::new` and
  `build_mpc_tls_config` take the `Option<[u8; 32]>` through to `mpc_tls::Config`.
- Proxy-TLS cannot fix or check the client random, so `commit_with_client_random` fails (config error) before
  sending anything when the protocol config is proxy-TLS, and `accept_with_client_random` rejects such a
  session (`reject(..)`, then a config error) instead of silently running it without the check.

Session label v1.4 (client-bound witness acks, guard `docs/session-witness-v4.md`) adds an optional check:
- `tlsn-mpc-tls`: `Config` gains `client_random_check: Option<ClientRandomCheck>` (a
  `Fn(&[u8; 32]) -> Result<(), String>`, re-exported as `tlsn_mpc_tls::ClientRandomCheck`). The follower runs it on
  `SetClientRandom`, before the leader's ClientHello reaches the server, and fails the handshake with
  `"client random refused: <reason>"` if it errs. The notary uses it as a replay cache (refuse a client random
  it has seen before, and record it); its receipt is signed later, in the server data hook (below).
- `tlsn`: `Verifier<CommitStart<_>>::accept_with_client_random_policy(Option<[u8; 32]>, Option<ClientRandomCheck>)`;
  `accept_with_client_random(cr)` is that with no check. Proxy-TLS is rejected when either is set.

Session label v1.4 round 3 adds a follower-side hook for the notary's receipt (guard `docs/session-witness-v4.md`
section 6): the receipt must exist as soon as the prover can see any of the server's reply, and not before (a session
that fails before the reply must not be receipted).
- `tlsn-mpc-tls`: `Config` gains `server_data_hook: Option<ServerDataHook>` (a `Fn() -> Result<(), String>`,
  re-exported as `tlsn_mpc_tls::ServerDataHook`). The follower runs it once, BEFORE the first moment the leader can
  learn server data after the handshake:
  - on `Message::Flush`, before the record layer decrypts (online, in MPC) a received record that is server data;
  - at `Message::CloseConnection`, before `RecordLayer::commit` reveals the server write key to the leader (the
    deferred-decryption path: the key lets the leader decrypt every record it holds, also records it never sent to
    the follower).
  "Server data" (`record_layer::ServerDataFilter`) is every received record except the server's Finished (the first
  record after the server's ChangeCipherSpec, `seq == 0`, type handshake, 16-byte ciphertext) and one 2-byte alert
  (a server that closes or fails before replying). With the hook set, a close when no server data was ever pushed
  fails with `"no server data after the handshake: the follower does not reveal the server write key"`, so a session
  that failed before the reply never runs the hook; an `Err` from the hook fails the session before anything is
  decrypted. Residual: the content type and ciphertext of a pushed record are the leader's word until its tag is
  checked (in the same flush), so a modified leader can label the start of a reply record, cut to 16 (2) bytes, as the
  Finished (the alert) and learn those at most 18 bytes in public mode before the tag check fails the session.
  tlsn beta.1 has no "first application data" event on the follower; these two points are where the follower's
  participation first lets the leader learn server plaintext, so they are the closest sound hook.
- `tlsn`: `Verifier<CommitStart<_>>::accept_with_follower_hooks(client_random, check, server_data)`;
  `accept_with_client_random_policy(cr, check)` is that with no hook. Proxy-TLS is rejected when any is set.

Server signature algorithm (a bug fix, not a session feature):
- `tlsn-mpc-tls`: `leader.rs` takes the hash from the algorithm that verified the ServerKeyExchange signature and the
  curve from the leaf certificate's key. Upstream records P-256 for every ECDSA key, so a presentation from a server
  with a P-384 key fails with "invalid server signature". The label selects the check and cannot weaken it: a
  verifier refuses a label that does not fit the certificate's key.

Without the new calls, and for a server without a P-384 key, behaviour is byte-for-byte that of upstream (same wire
protocol, same `VERSION`).

Manifests: workspace dependencies were spelled out (`workspace = true` cannot cross workspaces): sibling
tlsn crates point at the same git tag, mpz crates at the same rev, crates.io crates at the same version
requirements; `tlsn-mpc-tls` also declares `rustls-webpki` and `rustls-pki-types` to read the leaf's key, as `tlsn`
does; dev-dependencies, `[lints]` and the `tests/` directory were dropped (not built here).
`Cargo.lock` keeps every resolved version; only `source` of `tlsn` and `tlsn-mpc-tls` disappears.

## Security notes

- Only the client random is fixed. The ECDHE key shares (leader's and follower's) stay secret and random:
  deriving them from public values would break the confidentiality of the session.
- The prover cannot put a different random in the ClientHello it sends to the server than in
  `SetClientRandom`: the follower derives the session keys and checks the server's ServerKeyExchange
  signature with the client random it holds, so a different one fails the handshake.
- A publicly known client random does not weaken TLS 1.2: it is public in every handshake anyway (sent in
  clear); its job is uniqueness/freshness, which drand + the notary nonce provide.

## Upgrading tlsn

Re-apply `guard-patch.diff` to the new release's `crates/mpc-tls/src` and `crates/tlsn/src` (or drop the
patch if upstream gains a configurable client random), refresh the manifests, `cargo update -p tlsn`.
