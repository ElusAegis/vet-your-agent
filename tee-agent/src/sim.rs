//! The simulated TEE platform `guard-sim-tee/1`.
//!
//! What it models: an enclave whose code is identified by a measurement, which generates its keys inside and gets
//! a quote over (measurement, report data) signed by a platform vendor key that the host does not hold. What it
//! does NOT enforce: here the "vendor key" is a file the enclave process reads, and the enclave is an ordinary
//! process the host could inspect. The trust model is emulated so that the protocol, the witnesses and the attacks
//! that do not break the TEE itself can be run and measured; it is not a security boundary. On real hardware the
//! quote is an AWS Nitro attestation document (PCR0 as measurement, `user_data` as report data, AWS root
//! certificate chain) or an Intel TDX / AMD SEV-SNP quote checked through DCAP / the AMD KDS.

use crate::wire::{quote_digest, sign, Quote, PLATFORM_SIM};
use alloy::primitives::{Address, B256};
use alloy::signers::local::PrivateKeySigner;
use anyhow::{Context, Result};
use sha2::{Digest, Sha256};

/// Measurement of the running enclave image: sha256 of this executable. Any change to the code changes it, so an
/// AID that pins it pins the code.
pub fn measurement() -> Result<B256> {
    let exe = std::env::current_exe().context("current executable")?;
    let bytes = std::fs::read(&exe).with_context(|| format!("reading {}", exe.display()))?;
    Ok(B256::from_slice(&Sha256::digest(&bytes)))
}

/// The simulated platform's quoting function.
pub struct SimPlatform {
    vendor: PrivateKeySigner,
    measurement: B256,
}

impl SimPlatform {
    pub fn new(vendor: PrivateKeySigner, measurement: B256) -> Self {
        Self {
            vendor,
            measurement,
        }
    }

    pub fn vendor(&self) -> Address {
        self.vendor.address()
    }

    pub fn measurement(&self) -> B256 {
        self.measurement
    }

    pub fn quote(&self, report_data: B256) -> Result<Quote> {
        Ok(Quote {
            platform: PLATFORM_SIM.into(),
            measurement: self.measurement,
            report_data,
            vendor: self.vendor.address(),
            signature: sign(&self.vendor, quote_digest(self.measurement, report_data))?,
        })
    }
}
