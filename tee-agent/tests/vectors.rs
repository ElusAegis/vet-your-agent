//! Checks the copied guard.tee.v1 encodings against guard's vectors (`tests/vectors/tee.json`, written by
//! ElusAegis/guard `attester/tests/tee_vectors.rs`; copy both files over when they change).

use alloy::primitives::{hex, Address, B256};
use k256::SecretKey;
use serde_json::Value;
use tee_agent::crypto::{self, open, public_sec1};
use tee_agent::decision::{parse_candidates, parse_distribution, pick};
use tee_agent::wire::{self, Admission, AdmitRequest, EscrowBundle, Label, Quote, RevealedShare};

fn v() -> Value {
    serde_json::from_str(include_str!("vectors/tee.json")).unwrap()
}

fn b(v: &Value) -> B256 {
    v.as_str().unwrap().parse().unwrap()
}

#[test]
fn tags_and_domain() {
    let v = v();
    let t = &v["tags"];
    assert_eq!(crypto::tag(crypto::TAG_QUOTE), b(&t["quote"]));
    assert_eq!(crypto::tag(crypto::TAG_REPORT), b(&t["report"]));
    assert_eq!(crypto::tag(crypto::TAG_SHARE), b(&t["share"]));
    assert_eq!(crypto::tag(crypto::TAG_SEED), b(&t["seed"]));
    assert_eq!(crypto::tag(crypto::TAG_DRAW), b(&t["draw"]));
    assert_eq!(crypto::tag(crypto::TAG_OUTCOME), b(&t["outcome"]));
    assert_eq!(crypto::tag(crypto::TAG_BUNDLE), b(&t["bundle"]));
    assert_eq!(v["version"], wire::VERSION);
    let label: Label = serde_json::from_value(v["label"].clone()).unwrap();
    assert_eq!(
        wire::witness_domain(label.chain_id).separator(),
        b(&v["witnessDomainSeparator"])
    );
}

#[test]
fn quote_request_admissions() {
    let v = v();
    let label: Label = serde_json::from_value(v["label"].clone()).unwrap();
    let sk_bytes = b(&v["encSecretKey"]);
    let sk = SecretKey::from_bytes((&sk_bytes.0).into()).unwrap();
    assert_eq!(
        hex::encode_prefixed(public_sec1(&sk)),
        v["encKey"].as_str().unwrap()
    );

    let quote: Quote = serde_json::from_value(v["quote"].clone()).unwrap();
    quote.verify_sim().unwrap();
    assert_eq!(quote.digest(), b(&v["quoteDigest"]));
    assert_eq!(quote.hash(), b(&v["quoteHash"]));
    let req: AdmitRequest = serde_json::from_value(v["admitRequest"].clone()).unwrap();
    assert_eq!(
        wire::report_data(
            &label,
            b(&v["aidHash"]),
            req.hello.enclave,
            &req.hello.enc_key
        ),
        quote.report_data
    );
    assert_eq!(req.digest(), b(&v["admitRequestDigest"]));

    for a in v["admissions"].as_array().unwrap() {
        let adm: Admission = serde_json::from_value(a["admission"].clone()).unwrap();
        assert_eq!(adm.digest(), b(&a["digest"]));
        adm.verify().unwrap();
        // The share the witness revealed matches its commitment.
        let share = v["shares"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["witness"].as_str().unwrap().parse::<Address>().unwrap() == adm.witness)
            .unwrap();
        assert_eq!(
            wire::share_commit(adm.enclave, b(&share["share"])),
            adm.share_commit
        );
    }
}

#[test]
fn seed_draw_and_pick() {
    let v = v();
    let label: Label = serde_json::from_value(v["label"].clone()).unwrap();
    let shares: Vec<RevealedShare> = v["shares"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| RevealedShare {
            witness: s["witness"].as_str().unwrap().parse::<Address>().unwrap(),
            share: b(&s["share"]),
        })
        .collect();
    let seed = wire::seed(&label, b(&v["drandRandomness"]).0, &shares).unwrap();
    assert_eq!(seed, b(&v["seed"]));
    assert_eq!(wire::draw(seed), v["draw"].as_u64().unwrap());

    let c = &v["candidates"];
    let parsed: Vec<(String, String)> = parse_candidates(c["text"].as_str().unwrap()).unwrap();
    let want: Vec<(String, String)> = serde_json::from_value(c["parsed"].clone()).unwrap();
    assert_eq!(parsed, want);

    let d = &v["distribution"];
    let ids: Vec<String> = serde_json::from_value(d["ids"].clone()).unwrap();
    let weights = parse_distribution(d["text"].as_str().unwrap(), &ids).unwrap();
    assert_eq!(serde_json::to_value(&weights).unwrap(), d["weights"]);
    for p in d["picks"].as_array().unwrap() {
        assert_eq!(
            pick(&weights, p["draw"].as_u64().unwrap()),
            p["index"].as_u64().unwrap() as usize
        );
    }
}

#[test]
fn outcome_and_ecies() {
    let v = v();
    let o = &v["outcome"];
    let digest = wire::outcome_digest(o["body"].as_str().unwrap().as_bytes());
    assert_eq!(digest, b(&o["digest"]));
    let sig = hex::decode(o["signature"].as_str().unwrap()).unwrap();
    assert_eq!(
        wire::recover(digest, &sig).unwrap(),
        o["signer"].as_str().unwrap().parse::<Address>().unwrap()
    );
    let sk = SecretKey::from_bytes((&b(&v["encSecretKey"]).0).into()).unwrap();
    let ct = hex::decode(v["ecies"]["ciphertext"].as_str().unwrap()).unwrap();
    assert_eq!(
        open(&sk, &ct).unwrap(),
        v["ecies"]["plaintext"].as_str().unwrap().as_bytes()
    );
}

#[test]
fn escrow_bundle() {
    let v = v();
    let bundle: EscrowBundle = serde_json::from_value(v["bundle"]["bundle"].clone()).unwrap();
    assert_eq!(bundle.digest(), b(&v["bundle"]["digest"]));
    bundle.verify().unwrap();
}
