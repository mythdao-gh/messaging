//! Ziren guest scaffold for the K-1 batch-decision statement.
//!
//! The shared native core is linked here. Witness serialization and proof host
//! setup are the next milestone; no proof is claimed by this scaffold alone.

#![no_std]
#![no_main]

zkm_zkvm::entrypoint!(main);

pub fn main() {
    // Keep the native codec linked so the guest and node cannot diverge.
    let _ = core::any::TypeId::of::<myth_messaging::BatchHeader>();
}
