pub mod commit;
pub mod connection;
pub mod disclosure;
pub mod notarise;
pub mod notary;
pub mod onchain;
pub mod replay;
pub mod roots;
pub mod save_proof;
mod server_key;
pub mod session_label;
pub mod setup;

use futures::{AsyncRead, AsyncWrite};

/// A bidirectional byte stream between the prover and the notary.
pub trait NotaryIo: AsyncRead + AsyncWrite + Send + Sync + Unpin + 'static {}
impl<T: AsyncRead + AsyncWrite + Send + Sync + Unpin + 'static> NotaryIo for T {}

/// Boxed prover <-> notary transport (TCP, TLS-over-TCP or in-process pipe).
pub type BoxedNotaryIo = Box<dyn NotaryIo>;
