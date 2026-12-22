//! Concrete hardware adapters backed by `yubikit` and `ykman`.

pub mod yubikit_ops;

pub use yubikit_ops::YubiKitHardwareOps;
