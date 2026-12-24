//! Presets for automated benchmarking.
//!
//! Provides predefined notary, prover, and model configurations for benchmarking.

mod model;
mod notary;
mod prover;

pub use model::load_model_presets;
pub use notary::{load_notary_presets, parse_network_setting};
pub use prover::load_prover_presets;

/// The presets named in `names`, a list separated by commas from the
/// environment variable `var`. Unknown names are skipped with a warning.
fn select<'a, T>(
    var: &str,
    names: &str,
    presets: &'a [T],
    name_of: impl Fn(&T) -> &'static str,
) -> Vec<&'a T> {
    let mut selected = Vec::new();
    for name in names.split(',').map(str::trim) {
        match presets.iter().find(|p| name_of(p) == name) {
            Some(preset) => selected.push(preset),
            None => tracing::warn!("Unknown preset '{name}' in {var}, skipping"),
        }
    }
    if selected.is_empty() {
        let available: Vec<_> = presets.iter().map(name_of).collect();
        tracing::warn!(
            "No valid presets found in {var}. Available: {}",
            available.join(", ")
        );
    } else {
        tracing::info!("Using {} preset(s) from {var}", selected.len());
    }
    selected
}

#[cfg(test)]
mod tests {
    use super::select;

    #[test]
    fn selects_known_names_in_the_order_given() {
        let presets = ["a", "b", "c"];
        assert_eq!(select("V", "c, x,a", &presets, |p| p), [&"c", &"a"]);
        assert!(select("V", "", &presets, |p| p).is_empty());
    }
}
