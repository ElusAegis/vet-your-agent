//! One commitment for a whole run (guard `docs/SESSIONS.md` section 9).

use super::*;
use ai_passport::commit::run::{model_calls, RunConnection, RunLimits, SharedRun, RUN_FILE};
use ai_passport::commit::PageEvidence;
use ai_passport::fetch::FetchOutcome;
use ai_passport::ChatMessage;

const LIMITS: RunLimits = RunLimits {
    sent: 4096,
    received: 4096,
    requests: 6,
};
const STEP_SECS: u32 = 120;

impl Harness {
    async fn open_run(&self, model: &str, limits: RunLimits) -> anyhow::Result<SharedRun> {
        let run =
            RunConnection::open(&self.notary(0), &self.model(model)?, limits, STEP_SECS).await?;
        Ok(Arc::new(tokio::sync::Mutex::new(run)))
    }

    async fn page(&self, run: &SharedRun, step: u32, path: &str) -> anyhow::Result<FetchOutcome> {
        let url = format!("https://localhost:{}{path}", self.server_port);
        let mut nc = self.notary(step);
        nc.commit.as_mut().unwrap().run = Some(run.clone());
        notarised_get(
            &nc,
            &parse_https_url(&url).unwrap(),
            &Extractor::Json("/ethereum/usd".into()),
            256,
            true,
            &self.dir.join(format!("step-{step}.json")),
            &self.dir.join(format!("step-{step}.full.json")),
            None,
        )
        .await
    }

    /// Of every connection with the server that has ended, once there are `n`.
    async fn exchanges(&self, n: usize) -> Vec<Vec<(Vec<u8>, String)>> {
        loop {
            let seen = self.seen.lock().unwrap().clone();
            if seen.len() >= n {
                assert_eq!(seen.len(), n);
                return seen.into_iter().map(|s| s.exchanges).collect();
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    fn events(&self) -> Vec<(u64, String)> {
        let text = std::fs::read_to_string(self.dir.join("events.jsonl")).unwrap();
        let event = |l| {
            let e: Value = serde_json::from_str(l).unwrap();
            let kind = e["kind"].as_str().unwrap().to_string();
            (e["step"].as_u64().unwrap(), kind)
        };
        text.lines().map(event).collect()
    }
}

async fn honest_run(name: &str, random: Random) {
    let h = Harness::with(name, random, true).await;
    let run = h.open_run("local-model", LIMITS).await.unwrap();
    let mut config = h.model("local-model").unwrap();
    let mut sent = Vec::new();
    let mut fetches = Vec::new();
    for (step, user) in [(0, "What now?"), (2, "And now?"), (4, "Finally?")] {
        if step > 0 {
            let page = h.page(&run, step - 1, "/price?ids=ethereum").await.unwrap();
            assert_eq!(page.extracted.text, "2500.12");
            fetches.push(page);
        }
        let mut run = run.lock().await;
        let call = run.model_call(step, &config, user).await.unwrap();
        assert_eq!(call.reply, REPLY);
        config.history.push(ChatMessage::user(user));
        config.history.push(ChatMessage::assistant(&call.reply));
        sent.push(call.sent);
    }
    let file = h.dir.join(RUN_FILE);
    let run = Arc::into_inner(run).unwrap().into_inner();
    run.finish(&["x-api-key"], &file).await.unwrap();

    // Every byte is shown but the key in each request.
    let p = inspect_presentation(&file).unwrap();
    let hold = usize::from(random != Random::Drand);
    let seen = h.exchanges(3).await;
    let (pages, model) = (&seen[..2], &seen[2]);
    assert_eq!(model.len(), hold + 5);
    let all: Vec<u8> = model.iter().flat_map(|(r, _)| r.clone()).collect();
    let received: String = model.iter().map(|(_, r)| r.as_str()).collect();
    assert_eq!(p.recv, received.as_bytes());
    assert_eq!(p.recv_disclosed, std::slice::from_ref(&(0..p.recv.len())));
    let hidden = String::from_utf8(all.clone()).unwrap();
    let hidden = hidden.replace(API_KEY, &"\0".repeat(API_KEY.len()));
    assert_eq!(p.sent, hidden.as_bytes());
    assert_eq!(p.sent_disclosed.len(), hold + 5 + 1);
    assert!(!hidden.contains("connection:"));
    let c = h.evidence(0);
    assert_eq!(hidden.matches("\"metadata\"").count(), 1);
    assert!(contains(&model[hold].0, &metadata(&c.value)));

    // Each page request hashes the reply to the announcement right before it.
    for (i, (page, fetch)) in pages.iter().zip(&fetches).enumerate() {
        let step = 2 * i as u32 + 1;
        let evidence = h.dir.join(format!("page-{step}.json"));
        let e = PageEvidence::read(&evidence).unwrap();
        let (announcement, reply) = &model[hold + step as usize];
        let c = hex::encode(e.commitment);
        let body =
            format!(r#"{{"messages":[{{"content":"{c}","role":"user"}}],"model":"local-model"}}"#);
        assert!(contains(
            announcement,
            "POST /v1/messages/count_tokens HTTP/1.1\r\n"
        ));
        assert!(announcement.ends_with(body.as_bytes()));
        assert_eq!(e.announced_reply, sha256(reply.as_bytes()));
        let hashed = [
            &b"GUARD-PAGE-v1\0\0\0"[..],
            &e.commitment,
            &e.salt,
            &e.announced_reply,
        ];
        assert_eq!(e.value, sha256(&hashed.concat()));
        let [(request, _)] = &page[..] else {
            panic!("a page connection has one request")
        };
        assert_eq!(
            *request,
            insert_parameter(&fetch.request, &e.value).unwrap()
        );
        for file in [&fetch.presentation, &fetch.full_presentation] {
            let mut sum = inspect_presentation(file).unwrap();
            assert_eq!(sum.sent, *request);
            e.take_out(&mut sum).unwrap();
            assert_eq!(sum.sent, fetch.request);
        }
        let mut names: Vec<String> =
            serde_json::from_slice::<serde_json::Map<_, _>>(&std::fs::read(&evidence).unwrap())
                .unwrap()
                .into_iter()
                .map(|(k, _): (String, Value)| k)
                .collect();
        names.sort_unstable();
        let expected =
            "announcedReply clientRandom commitment salt serverKey serverRandom step value";
        assert_eq!(names.join(" "), expected);
    }
    assert!(!h.dir.join("commitment-1.json").exists());
    assert_eq!(h.chain.lock().unwrap().txs.len(), 1);

    // The parts are the calls that were made; the pages in another order, or
    // one less, are not those of the presentation.
    let calls = model_calls(&p, &h.dir, &[1, 3]).unwrap();
    for (call, sent) in calls.iter().zip(&sent) {
        let text = String::from_utf8(sent.clone()).unwrap();
        let text = text.replace(API_KEY, &"\0".repeat(API_KEY.len()));
        assert_eq!(call.sent, text.as_bytes());
        assert_eq!(call.sent_disclosed.len(), 2);
        assert_eq!(
            call.recv_disclosed,
            std::slice::from_ref(&(0..call.recv.len()))
        );
        assert!(contains(&call.recv, REPLY));
    }
    assert_eq!(calls.len(), 3);
    for pages in [&[3, 1][..], &[1], &[]] {
        assert!(model_calls(&p, &h.dir, pages).is_err());
    }

    let step =
        |n, kinds: &str| -> Vec<_> { kinds.split(' ').map(|k| (n, k.to_string())).collect() };
    let page = "connect announce random request reply signed";
    let expected = [
        step(0, "connect commit random request reply"),
        step(1, page),
        step(2, "request reply"),
        step(3, page),
        step(4, "request reply"),
        step(0, "signed"),
    ];
    assert_eq!(h.events(), expected.concat());
    std::fs::remove_dir_all(&h.dir).unwrap();
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    use sha2::Digest;
    sha2::Sha256::digest(bytes).into()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn run_with_two_pages_has_one_commitment() {
    honest_run("run", Random::Beacon).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn run_with_drand_has_no_hold_request() {
    honest_run("run-drand", Random::Drand).await;
}

/// The second model call finds the connection closed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn closed_model_connection_ends_the_run() {
    let h = Harness::new("run-closed").await;
    let run = h.open_run(CLOSING_MODEL, LIMITS).await.unwrap();
    let config = h.model(CLOSING_MODEL).unwrap();
    let mut open = run.lock().await;
    open.model_call(0, &config, "What now?").await.unwrap();
    h.exchanges(1).await;
    for why in ["failed after 1 model calls", "has failed before"] {
        let e = open.model_call(1, &config, "And now?").await;
        let e = format!("{:#}", e.err().unwrap());
        assert!(e.contains(why), "{e}");
    }
    // Another run of the agent finds the commitment.
    let e = h.open_run(CLOSING_MODEL, LIMITS).await.unwrap_err();
    assert!(format!("{e:#}").contains("never retried"), "{e:#}");
    h.exchanges(1).await;
    std::fs::remove_dir_all(&h.dir).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn page_that_breaks_after_its_announcement_is_an_error() {
    let h = Harness::new("run-page").await;
    let run = h.open_run("local-model", LIMITS).await.unwrap();
    let config = h.model("local-model").unwrap();
    let call = run.lock().await.model_call(0, &config, "What now?").await;
    call.unwrap();
    let e = h.page(&run, 1, "/broken").await.unwrap_err();
    assert!(format!("{e:#}").contains("no complete head"), "{e:#}");
    // Announced, and its request went out, once.
    assert!(h.dir.join("page-1.json").exists());
    assert!(!h.dir.join("step-1.json").exists());
    assert_eq!(h.exchanges(1).await[0].len(), 1);
    // The same step cannot be announced for another connection.
    let e = h.page(&run, 1, "/price").await.unwrap_err();
    assert!(format!("{e:#}").contains("page-1.json"), "{e:#}");
    std::fs::remove_dir_all(&h.dir).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn run_over_its_limits_says_so() {
    let small = |sent, received| RunLimits {
        sent,
        received,
        requests: 3,
    };
    for (name, limits, why) in [
        (
            "run-sent",
            small(500, 2048),
            "the run has no room for this request",
        ),
        ("run-received", small(2048, 400), "max_recv"),
    ] {
        let h = Harness::new(name).await;
        let run = h.open_run("local-model", limits).await.unwrap();
        let config = h.model("local-model").unwrap();
        let mut run = run.lock().await;
        run.model_call(0, &config, "What now?").await.unwrap();
        let e = run.model_call(1, &config, "And now?").await;
        let e = format!("{:#}", e.err().unwrap());
        assert!(e.contains(why) && e.contains("never tried again"), "{e}");
        std::fs::remove_dir_all(&h.dir).unwrap();
    }
}
