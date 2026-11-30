//! Compile-time-ish guards on `Tx` enum size.
//!
//! This file pins the resulting sizes so an accidental future field
//! addition surfaces as a test failure rather than a silent footprint
//! regression. Numbers are platform-dependent (alignment), so the assertions
//! cap rather than equal — bumping the cap deliberately is a one-line
//! review item, but a 2× regression would break the build.

#![allow(clippy::indexing_slicing)] // tests may index; the panic-freedom lock targets src
use core::mem::size_of;
use hellas_kernel::{Auth, Funding, Payout, Proof, Terms, Tx, WebAuthnAssertion};

#[test]
fn tx_size_within_envelope() {
    // Both witnesses and the terms reveal are carried inline.
    assert!(
        size_of::<Tx>() <= 6 * 1024,
        "Tx size {} exceeds 6 KiB cap",
        size_of::<Tx>(),
    );
}

#[test]
fn component_sizes() {
    // Per-component sizes for visibility. Bumping any of these caps is a
    // deliberate review item.
    // Mutual carries two inline Auth witnesses, so Proof is sized by the
    // WebAuthn worst case just like Tx::Open.
    assert!(
        size_of::<Proof>() <= 2 * 2304 + 1024,
        "Proof size {}",
        size_of::<Proof>()
    );
    assert!(size_of::<Auth>() <= 2304, "Auth size {}", size_of::<Auth>());
    assert!(
        size_of::<WebAuthnAssertion>() <= 2304,
        "WebAuthnAssertion size {}",
        size_of::<WebAuthnAssertion>(),
    );
    assert!(
        size_of::<Funding>() <= 320,
        "Funding size {}",
        size_of::<Funding>(),
    );
    // A scoped delegate adds a price and expiry to a payout.
    assert!(
        size_of::<Payout>() <= 152,
        "Payout size {}",
        size_of::<Payout>(),
    );
    // Paid terms determine the bounded maximum encoded size.
    assert!(
        size_of::<Terms>() <= 1056,
        "Terms size {}",
        size_of::<Terms>()
    );
}
