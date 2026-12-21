//! Chunked responses, as sent by model APIs that do not announce a length.

use axum::body::{to_bytes, Body, Bytes};
use axum::http::header::CONTENT_LENGTH;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use futures::stream::{self, StreamExt};
use std::convert::Infallible;
use std::time::Duration;

/// Pause before each chunk, so that each is written to the socket on its own.
const CHUNK_PAUSE: Duration = Duration::from_millis(20);

/// Split `body` into 3 or 4 pieces; a body under 3 bytes gives one per byte.
fn pieces(body: &Bytes) -> Vec<Bytes> {
    let size = body.len().div_ceil(4).max(1);
    (0..body.len())
        .step_by(size)
        .map(|at| body.slice(at..body.len().min(at + size)))
        .collect()
}

/// Replace a sized response by a chunked one with the same body.
pub async fn send_chunked(response: Response) -> Response {
    let (mut parts, body) = response.into_parts();
    let body = match to_bytes(body, usize::MAX).await {
        Ok(body) => body,
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    };
    parts.headers.remove(CONTENT_LENGTH);
    let chunks = stream::iter(pieces(&body)).then(|piece| async {
        tokio::time::sleep(CHUNK_PAUSE).await;
        Ok::<_, Infallible>(piece)
    });
    Response::from_parts(parts, Body::from_stream(chunks))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_into_at_least_three_pieces() {
        for len in 3..100 {
            let body = Bytes::from(vec![7; len]);
            let parts = pieces(&body);
            assert!((3..=4).contains(&parts.len()), "{len}: {}", parts.len());
            assert!(parts.iter().all(|p| !p.is_empty()));
            assert_eq!(parts.concat(), body);
        }
        assert!(pieces(&Bytes::new()).is_empty());
    }

    #[tokio::test]
    async fn drops_the_length_and_keeps_the_body() {
        let sized = ([(CONTENT_LENGTH, "11")], "hello world").into_response();
        let chunked = send_chunked(sized).await;
        assert!(!chunked.headers().contains_key(CONTENT_LENGTH));
        let body = to_bytes(chunked.into_body(), usize::MAX).await.unwrap();
        assert_eq!(body, "hello world");
    }
}
