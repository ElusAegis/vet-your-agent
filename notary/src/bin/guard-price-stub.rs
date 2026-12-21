//! `guard-price-stub`: a stand-in price API for GUARD trace tests and the
//! local demo, so that no witness ever calls a real API.
//!
//!   GET  <any path>          {"ethereum":{"usd":<price>}}   (CoinGecko `simple/price` shape)
//!   POST /set?usd=<price>    change the price (e.g. between slots)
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
}

type Price = Arc<Mutex<serde_json::Number>>;

fn parse_price(s: &str) -> Result<serde_json::Number> {
    serde_json::from_str(s.trim()).with_context(|| format!("price '{s}' is not a JSON number"))
}

fn body(p: &serde_json::Number) -> serde_json::Value {
    serde_json::json!({"ethereum": {"usd": p}})
}

fn app(price: Price) -> Router {
    Router::new()
        .route("/set", post(set))
        .fallback(get_price)
        .with_state(price)
}

async fn get_price(State(p): State<Price>) -> Response {
    let v = body(&p.lock().unwrap_or_else(|e| e.into_inner()));
    Json(v).into_response()
}

async fn set(State(p): State<Price>, Query(q): Query<HashMap<String, String>>) -> Response {
    match q.get("usd").map(|u| parse_price(u)) {
        Some(Ok(n)) => {
            info!("price set to {n}");
            *p.lock().unwrap_or_else(|e| e.into_inner()) = n.clone();
            Json(body(&n)).into_response()
        }
        Some(Err(e)) => (StatusCode::BAD_REQUEST, format!("{e:#}")).into_response(),
        None => (StatusCode::BAD_REQUEST, "usd=<price> is required").into_response(),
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
    let price = Arc::new(Mutex::new(parse_price(&a.usd)?));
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
        let price = Arc::new(Mutex::new(parse_price("2500.12").unwrap()));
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
    }
}
