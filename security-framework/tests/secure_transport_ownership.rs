//! Compile-time ownership contracts. No test calls a native function.
use core_foundation::base::{FromMutVoid, FromVoid, TCFType, ToVoid};
use core_foundation::ConcreteCFType;
use security_framework::base::Result;
use security_framework::certificate::SecCertificate;
use security_framework::cipher_suite::CipherSuite;
use security_framework::identity::SecIdentity;
use security_framework::secure_transport::{
    MidHandshakeSslStream, SslAuthenticate, SslContext, SslContextMut,
    SslProtocol, SslStream,
};
use std::borrow::BorrowMut;
use std::io::Cursor;
use std::ops::DerefMut;

// If a forbidden implementation reappears, inference has two possible choices
// and fails while compiling this test. No value or native context is created.
macro_rules! assert_not_impl {
    ($ty:ty: $bound:path) => {
        const _: fn() = || {
            trait AmbiguousIfImpl<A> {
                fn check() {}
            }
            impl<T: ?Sized> AmbiguousIfImpl<()> for T {}
            impl<T: ?Sized + $bound> AmbiguousIfImpl<u8> for T {}
            let _ = <$ty as AmbiguousIfImpl<_>>::check;
        };
    };
}

assert_not_impl!(SslContext: Clone);
assert_not_impl!(SslContext: Sync);
assert_not_impl!(SslContext: TCFType);
assert_not_impl!(SslContext: ConcreteCFType);
assert_not_impl!(SslContext: FromVoid);
assert_not_impl!(SslContext: FromMutVoid);
assert_not_impl!(SslContext: ToVoid<SslContext>);
assert_not_impl!(&'static SslContext: ToVoid<SslContext>);
assert_not_impl!(SslContextMut<'static>: Clone);
assert_not_impl!(SslContextMut<'static>: Send);
assert_not_impl!(SslContextMut<'static>: Sync);
assert_not_impl!(SslContextMut<'static>: DerefMut);
assert_not_impl!(SslContextMut<'static>: AsMut<SslContext>);
assert_not_impl!(SslContextMut<'static>: BorrowMut<SslContext>);
assert_not_impl!(SslContextMut<'static>: Into<SslContext>);
assert_not_impl!(SslStream<Cursor<Vec<u8>>>: Sync);
assert_not_impl!(MidHandshakeSslStream<Cursor<Vec<u8>>>: Sync);
assert_not_impl!(SslStream<std::rc::Rc<()>>: Send);
assert_not_impl!(MidHandshakeSslStream<std::rc::Rc<()>>: Send);

fn assert_send<T: Send>() {}

const _: fn() = assert_send::<SslContext>;
const _: fn() = assert_send::<SslStream<Cursor<Vec<u8>>>>;
const _: fn() = assert_send::<MidHandshakeSslStream<Cursor<Vec<u8>>>>;

// Type-check all forwarding methods in an uncalled function. Inputs are genuine
// public types supplied by a hypothetical caller; none are forged or created.
fn configuration(
    context: &mut SslContextMut<'_>,
    name: &str,
    identity: &SecIdentity,
    certificates: &[SecCertificate],
    peer: &[u8],
    ciphers: &[CipherSuite],
    authenticate: SslAuthenticate,
    protocol: SslProtocol,
    protocols: &[&str],
    enabled: bool,
) -> Result<()> {
    context.set_peer_domain_name(name)?;
    context.set_certificate(identity, certificates)?;
    context.set_peer_id(peer)?;
    context.set_enabled_ciphers(ciphers)?;
    context.set_client_side_authenticate(authenticate)?;
    context.set_protocol_version_max(protocol)?;
    context.set_protocol_version_min(protocol)?;
    context.set_alpn_protocols(protocols)?;
    context.set_session_tickets_enabled(enabled)?;
    context.set_break_on_server_auth(enabled)?;
    context.set_break_on_cert_requested(enabled)?;
    context.set_break_on_client_auth(enabled)?;
    context.set_false_start(enabled)?;
    context.set_send_one_byte_record(enabled)?;
    let _ = context.peer_id()?;
    Ok(())
}

const _: fn(
    &mut SslContextMut<'_>, &str, &SecIdentity, &[SecCertificate], &[u8],
    &[CipherSuite], SslAuthenticate, SslProtocol, &[&str], bool,
) -> Result<()> = configuration;

fn settings(context: &mut SslContext) {
    let _ = context.settings_mut();
}
const _: fn(&mut SslContext) = settings;

fn stream_settings<S>(stream: &mut SslStream<S>) -> SslContextMut<'_> {
    stream.context_mut()
}
fn interrupted_settings<S>(stream: &mut MidHandshakeSslStream<S>) -> SslContextMut<'_> {
    stream.context_mut()
}
const _: fn(&mut SslStream<Cursor<Vec<u8>>>) -> SslContextMut<'_> = stream_settings;
const _: fn(&mut MidHandshakeSslStream<Cursor<Vec<u8>>>) -> SslContextMut<'_> =
    interrupted_settings;

#[cfg(target_os = "macos")]
fn macos_configuration(
    context: &mut SslContextMut<'_>,
    parameters: &[u8],
    certificates: &[SecCertificate],
    enabled: bool,
) -> Result<()> {
    use security_framework::os::macos::secure_transport::SslContextExt;
    let _ = context.diffie_hellman_params()?;
    context.set_diffie_hellman_params(parameters)?;
    let _ = context.certificate_authorities()?;
    context.set_certificate_authorities(certificates)?;
    context.add_certificate_authorities(certificates)?;
    let _ = context.allow_server_identity_change()?;
    context.set_allow_server_identity_change(enabled)?;
    let _ = context.fallback()?;
    context.set_fallback(enabled)?;
    let _ = context.break_on_client_hello()?;
    context.set_break_on_client_hello(enabled)?;
    Ok(())
}
#[cfg(target_os = "macos")]
const _: fn(&mut SslContextMut<'_>, &[u8], &[SecCertificate], bool) -> Result<()> =
    macos_configuration;
