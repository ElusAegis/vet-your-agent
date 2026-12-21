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
  it has seen before); it holds no other GUARD logic.
- `tlsn`: `Verifier<CommitStart<_>>::accept_with_client_random_policy(Option<[u8; 32]>, Option<ClientRandomCheck>)`;
  `accept_with_client_random(cr)` is that with no check. Proxy-TLS is rejected when either is set.

Without the new calls behaviour is byte-for-byte that of upstream (same wire protocol, same `VERSION`).

Manifests: workspace dependencies were spelled out (`workspace = true` cannot cross workspaces): sibling
tlsn crates point at the same git tag, mpz crates at the same rev, crates.io crates at the same version
requirements; dev-dependencies, `[lints]` and the `tests/` directory were dropped (not built here).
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
