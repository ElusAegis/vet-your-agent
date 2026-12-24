//! Transcript types for recording HTTP request/response pairs.

use k256::ecdsa::{
    signature::{Signer, Verifier},
    Signature, SigningKey, VerifyingKey,
};
use serde::{Deserialize, Serialize};

/// A single entry in the transcript (request or response).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "direction", rename_all = "lowercase")]
pub enum TranscriptEntry {
    Request {
        method: String,
        path: String,
        headers: Vec<(String, String)>,
        body: String,
    },
    Response {
        status: u16,
        headers: Vec<(String, String)>,
        body: String,
    },
}

impl TranscriptEntry {
    /// Create a transcript entry from an HTTP request.
    pub fn request(
        method: String,
        path: String,
        headers: Vec<(String, String)>,
        body: String,
    ) -> Self {
        Self::Request {
            method,
            path,
            headers,
            body,
        }
    }

    /// Create a transcript entry from an HTTP response.
    pub fn response(status: u16, headers: Vec<(String, String)>, body: String) -> Self {
        Self::Response {
            status,
            headers,
            body,
        }
    }

    /// Memory that the entry takes, about: also many tiny headers must count.
    pub(crate) fn size(&self) -> usize {
        let (headers, rest) = match self {
            Self::Request {
                method,
                path,
                headers,
                body,
            } => (headers, method.len() + path.len() + body.len()),
            Self::Response { headers, body, .. } => (headers, body.len()),
        };
        // An allocation takes up to 32 bytes, however short the string.
        const HEADER: usize = size_of::<(String, String)>() + 2 * 32;
        let headers = headers.iter().map(|(n, v)| HEADER + n.len() + v.len());
        size_of::<Self>() + rest + headers.sum::<usize>()
    }

    /// Censor specified headers by replacing their values with X's.
    pub fn censor_headers(&mut self, headers_to_censor: &[String]) {
        let headers = match self {
            Self::Request { headers, .. } => headers,
            Self::Response { headers, .. } => headers,
        };

        for (name, value) in headers {
            if headers_to_censor
                .iter()
                .any(|h| h.eq_ignore_ascii_case(name))
            {
                *value = "X".repeat(value.len());
            }
        }
    }
}

/// What the signature covers.
#[derive(Serialize)]
struct Unsigned<'a> {
    target_host: &'a str,
    timestamp: &'a str,
    transcript: &'a [TranscriptEntry],
}

/// The attestation returned to the client, including a signature.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Attestation {
    /// The target host that was proxied to.
    pub target_host: String,
    /// Timestamp when attestation was generated.
    pub timestamp: String,
    /// The recorded transcript (censored).
    pub transcript: Vec<TranscriptEntry>,
    /// ECDSA signature over the attestation data (hex-encoded).
    pub signature: String,
}

impl Attestation {
    /// Build an attestation from a session's transcript and sign it.
    pub fn build_and_sign(
        mut transcript: Vec<TranscriptEntry>,
        target_host: String,
        censor_headers: &[String],
        signing_key: &SigningKey,
    ) -> Self {
        for entry in &mut transcript {
            entry.censor_headers(censor_headers);
        }

        let mut attestation = Self {
            target_host,
            timestamp: chrono::Utc::now().to_rfc3339(),
            transcript,
            signature: String::new(),
        };
        let signature: Signature = signing_key.sign(&attestation.signed_bytes());
        attestation.signature = hex::encode(signature.to_bytes());
        attestation
    }

    /// The JSON of [`Unsigned`].
    fn signed_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(&Unsigned {
            target_host: &self.target_host,
            timestamp: &self.timestamp,
            transcript: &self.transcript,
        })
        .expect("strings and numbers serialize")
    }

    /// Check the signature against `key` (ECDSA secp256k1 over SHA-256 of the
    /// JSON of `{target_host, timestamp, transcript}`).
    pub fn verify(&self, key: &VerifyingKey) -> Result<(), String> {
        let bytes = hex::decode(&self.signature).map_err(|e| e.to_string())?;
        let sig = Signature::from_slice(&bytes).map_err(|e| e.to_string())?;
        key.verify(&self.signed_bytes(), &sig)
            .map_err(|_| "attestation signature does not verify".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_censor_headers() {
        let mut entry = TranscriptEntry::request(
            "POST".into(),
            "/v1/messages".into(),
            vec![
                ("content-type".into(), "application/json".into()),
                ("x-api-key".into(), "sk-secret-key-12345".into()),
                ("Authorization".into(), "Bearer token123".into()),
            ],
            "{}".into(),
        );

        entry.censor_headers(&["x-api-key".into(), "authorization".into()]);

        if let TranscriptEntry::Request { headers, .. } = entry {
            assert_eq!(headers[0].1, "application/json");
            assert_eq!(headers[1].1, "XXXXXXXXXXXXXXXXXXX"); // 19 X's for "sk-secret-key-12345"
            assert_eq!(headers[2].1, "XXXXXXXXXXXXXXX"); // 15 X's for "Bearer token123"
        } else {
            panic!("Expected Request variant");
        }
    }

    fn key() -> SigningKey {
        SigningKey::from_bytes(&[7u8; 32].into()).unwrap()
    }

    fn transcript() -> Vec<TranscriptEntry> {
        vec![
            TranscriptEntry::request(
                "GET".into(),
                "/api/v3/simple/price?ids=bitcoin".into(),
                vec![("x-api-key".into(), "secret".into())],
                String::new(),
            ),
            TranscriptEntry::response(
                200,
                vec![("content-type".into(), "application/json".into())],
                r#"{"bitcoin":{"usd":1}}"#.into(),
            ),
        ]
    }

    #[test]
    fn attestation_signs_censored_transcript() {
        let sk = key();
        let att = Attestation::build_and_sign(
            transcript(),
            "api.coingecko.com".into(),
            &["x-api-key".into()],
            &sk,
        );
        att.verify(sk.verifying_key()).unwrap();
        let TranscriptEntry::Request { headers, .. } = &att.transcript[0] else {
            panic!("expected request");
        };
        assert_eq!(headers[0].1, "XXXXXX");
        // Round-trips through JSON (what clients store) and still verifies.
        let json = serde_json::to_string(&att).unwrap();
        let back: Attestation = serde_json::from_str(&json).unwrap();
        back.verify(sk.verifying_key()).unwrap();
    }

    #[test]
    fn signed_bytes_are_compact_json_in_this_order() {
        let att = Attestation::build_and_sign(transcript(), "h".into(), &[], &key());
        let expected = format!(
            concat!(
                r#"{{"target_host":"h","timestamp":"{}","transcript":["#,
                r#"{{"direction":"request","method":"GET","#,
                r#""path":"/api/v3/simple/price?ids=bitcoin","#,
                r#""headers":[["x-api-key","secret"]],"body":""}},"#,
                r#"{{"direction":"response","status":200,"#,
                r#""headers":[["content-type","application/json"]],"#,
                r#""body":"{{\"bitcoin\":{{\"usd\":1}}}}"}}]}}"#
            ),
            att.timestamp
        );
        assert_eq!(String::from_utf8(att.signed_bytes()).unwrap(), expected);
    }

    #[test]
    fn attestation_detects_tampering_and_wrong_key() {
        let sk = key();
        let att = Attestation::build_and_sign(transcript(), "h".into(), &[], &sk);
        let mut forged = att.clone();
        if let TranscriptEntry::Response { body, .. } = &mut forged.transcript[1] {
            *body = r#"{"bitcoin":{"usd":2}}"#.into();
        }
        assert!(forged.verify(sk.verifying_key()).is_err());
        let mut moved = att.clone();
        moved.target_host = "evil".into();
        assert!(moved.verify(sk.verifying_key()).is_err());
        let other = SigningKey::from_bytes(&[9u8; 32].into()).unwrap();
        assert!(att.verify(other.verifying_key()).is_err());
    }
}
