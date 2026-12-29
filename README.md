# macOS/iOS Security framework for Rust

[![Latest Version](https://img.shields.io/crates/v/security-framework.svg)](https://lib.rs/crates/security-framework)

[Documentation](https://docs.rs/security-framework)

Bindings to the Apple's `Security.framework`. Allows use of TLS and Keychain from Rust.

## License

Licensed under either of
 * Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or http://www.apache.org/licenses/LICENSE-2.0)
 * MIT license ([LICENSE-MIT](LICENSE-MIT) or http://opensource.org/licenses/MIT)

at your option.

### Contribution

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in the work by you shall be dual licensed as above, without any
additional terms or conditions.


## Secure Transport context ownership (breaking change)

`SslContext` now has a unique owner. It no longer implements `Clone`, `Sync`,
`TCFType` or `ConcreteCFType`, including their generic Core Foundation conversions
and typed-container aliases. Move an owned context into one handshake instead of
cloning or erasing it. Use ordinary Rust borrowing or a mutex when sharing an
owner. `Send` retains its existing transfer-between-threads assumption.

`SslStream::context_mut` and `MidHandshakeSslStream::context_mut` now return an
`SslContextMut` settings view. Chained setters continue to work; a saved view
requires a mutable binding. Helpers previously accepting `&mut SslContext` can
accept `&mut SslContextMut<'_>`; `SslContext::settings_mut` also provides a view
for a standalone context. Shared getters dereference the view, and the macOS
extension trait implements all existing settings and getters.

The view cannot extract or replace the context owner, and it is neither `Send`
nor `Sync`. Native-backed byte borrows prevent subsequent mutation until their
last use. This also applies to the borrowed macOS parameter-byte getter. Native
session-state checks, accepted values, protocol settings and error propagation
are unchanged. A null native constructor result now returns `errSSLInternal`
rather than constructing an invalid owner.
