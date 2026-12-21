//! `guard-price-stub`: a stand-in price API for GUARD trace tests and the
//! local demo, so that no witness or agent ever calls a real API.
//!
//!   GET  /markets            [{"question", "outcomes", "outcomePrices", ...}]  (Polymarket Gamma `/markets` shape)
//!   GET  <any other path>    {"ethereum":{"usd":<price>}}   (CoinGecko `simple/price` shape)
//!   POST /set?usd=<price>&yes=<p>   change the price / the market's Yes price (e.g. between slots)
//!
//! With `--tls-cert/--tls-key` it serves HTTPS (TLS 1.2 and 1.3): the trace
//! v2 agent's notarised fetches (guard `docs/FETCH.md`) need a TLS server
//! whose certificate chains to a root the prover trusts (a test CA via
//! `TLSN_EXTRA_ROOT_CA`, as for the stand-in model server).
//!
//! A trace AID points its oracle step at it, e.g.
//! `GET http://127.0.0.1:7070/simple/price?ids=ethereum&vs_currencies=usd#/ethereum/usd*1e8`,
//! and each witness runs with `--observe-allow http://127.0.0.1:7070/`.

use anyhow::{Context, Result};
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use clap::Parser;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tracing::info;

#[derive(Parser, Debug)]
#[command(
    name = "guard-price-stub",
    about = "Stand-in price API for GUARD trace tests"
)]
struct Args {
    /// Address to listen on
    #[arg(long, default_value = "127.0.0.1:7070")]
    listen: String,
    /// The ETH price in USD, as a JSON number (served exactly as written)
    #[arg(long, default_value = "2500.12")]
    usd: String,
    /// The `/markets` market's Yes price (0..1, served as a string as Gamma does)
    #[arg(long, default_value = "0.62")]
    yes: String,
    /// Serve HTTPS with this certificate chain (PEM) ...
    #[arg(long, requires = "tls_key")]
    tls_cert: Option<String>,
    /// ... and key (PEM)
    #[arg(long, requires = "tls_cert")]
    tls_key: Option<String>,
}

#[derive(Debug)]
struct Data {
    usd: serde_json::Number,
    yes: String,
}

type Price = Arc<Mutex<Data>>;

fn parse_price(s: &str) -> Result<serde_json::Number> {
    serde_json::from_str(s.trim()).with_context(|| format!("price '{s}' is not a JSON number"))
}

fn parse_prob(s: &str) -> Result<String> {
    let v: f64 = s
        .trim()
        .parse()
        .with_context(|| format!("'{s}' is not a number"))?;
    anyhow::ensure!((0.0..=1.0).contains(&v), "a Yes price is in 0..1");
    Ok(s.trim().to_string())
}

fn body(p: &serde_json::Number) -> serde_json::Value {
    serde_json::json!({"ethereum": {"usd": p}})
}

/// One market in Gamma's `/markets` shape (string-encoded outcome arrays).
fn markets(yes: &str) -> serde_json::Value {
    let no = format!("{:.2}", 1.0 - yes.parse::<f64>().unwrap_or(0.5));
    serde_json::json!([{
        "id": "512345",
        "question": "Will ETH close above $2,600 on December 31?",
        "slug": "eth-above-2600-dec-31",
        "outcomes": "[\"Yes\", \"No\"]",
        "outcomePrices": serde_json::to_string(&[yes, no.as_str()]).expect("strings"),
        "volume": "1824311.52",
        "active": true,
        "closed": false,
        "endDate": "2026-12-31T23:59:00Z",
    }])
}

fn app(price: Price) -> Router {
    Router::new()
        .route("/set", post(set))
        .route("/markets", axum::routing::get(get_markets))
        .fallback(get_price)
        .with_state(price)
}

async fn get_price(State(p): State<Price>) -> Response {
    let v = body(&p.lock().unwrap_or_else(|e| e.into_inner()).usd);
    Json(v).into_response()
}

async fn get_markets(State(p): State<Price>) -> Response {
    let v = markets(&p.lock().unwrap_or_else(|e| e.into_inner()).yes);
    Json(v).into_response()
}

async fn set(State(p): State<Price>, Query(q): Query<HashMap<String, String>>) -> Response {
    let usd = q.get("usd").map(|u| parse_price(u)).transpose();
    let yes = q.get("yes").map(|y| parse_prob(y)).transpose();
    match (usd, yes) {
        (Ok(None), Ok(None)) => (
            StatusCode::BAD_REQUEST,
            "usd=<price> or yes=<p> is required",
        )
            .into_response(),
        (Ok(usd), Ok(yes)) => {
            let mut d = p.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(n) = usd {
                info!("price set to {n}");
                d.usd = n;
            }
            if let Some(y) = yes {
                info!("market Yes price set to {y}");
                d.yes = y;
            }
            Json(body(&d.usd)).into_response()
        }
        (Err(e), _) | (_, Err(e)) => (StatusCode::BAD_REQUEST, format!("{e:#}")).into_response(),
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();
    let a = Args::parse();
    let price = Arc::new(Mutex::new(Data {
        usd: parse_price(&a.usd)?,
        yes: parse_prob(&a.yes)?,
    }));
    if let (Some(cert), Some(key)) = (&a.tls_cert, &a.tls_key) {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let tls = axum_server::tls_rustls::RustlsConfig::from_pem_file(cert, key)
            .await
            .context("--tls-cert/--tls-key")?;
        let addr: std::net::SocketAddr = a.listen.parse().context("--listen")?;
        info!(
            "price stub on https://{addr} serving ETH/USD {} and /markets (Yes {})",
            a.usd, a.yes
        );
        axum_server::bind_rustls(addr, tls)
            .serve(app(price).into_make_service())
            .await?;
        return Ok(());
    }
    let listener = tokio::net::TcpListener::bind(&a.listen)
        .await
        .with_context(|| format!("--listen {}", a.listen))?;
    info!(
        "price stub on http://{} serving ETH/USD {}",
        listener.local_addr()?,
        a.usd
    );
    axum::serve(listener, app(price)).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn serves_and_sets_the_price() {
        let price = Arc::new(Mutex::new(Data {
            usd: parse_price("2500.12").unwrap(),
            yes: "0.62".into(),
        }));
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(l, app(price)).await.unwrap() });
        let c = reqwest::Client::builder().no_proxy().build().unwrap();
        let get = |path: &'static str| {
            let c = c.clone();
            async move {
                c.get(format!("http://{addr}{path}"))
                    .send()
                    .await
                    .unwrap()
                    .text()
                    .await
                    .unwrap()
            }
        };
        assert_eq!(
            get("/simple/price?ids=ethereum&vs_currencies=usd").await,
            r#"{"ethereum":{"usd":2500.12}}"#
        );
        let r = c
            .post(format!("http://{addr}/set?usd=2399.5"))
            .send()
            .await
            .unwrap();
        assert!(r.status().is_success());
        assert_eq!(get("/x").await, r#"{"ethereum":{"usd":2399.5}}"#);
        let r = c
            .post(format!("http://{addr}/set?usd=abc"))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::BAD_REQUEST);
        assert!(parse_price("1e3").is_ok());
        let m: serde_json::Value = serde_json::from_str(&get("/markets").await).unwrap();
        assert_eq!(m[0]["outcomePrices"], "[\"0.62\",\"0.38\"]");
        let r = c
            .post(format!("http://{addr}/set?yes=0.3"))
            .send()
            .await
            .unwrap();
        assert!(r.status().is_success());
        let m: serde_json::Value = serde_json::from_str(&get("/markets").await).unwrap();
        assert_eq!(m[0]["outcomePrices"], "[\"0.3\",\"0.70\"]");
        assert!(parse_prob("1.5").is_err());
    }
}
