//! One-shot contactless card operations behind the PACE secure channel.
//!
//! Each operation owns one raw ISO-DEP transport for its whole lifetime:
//! it runs the PACE handshake with a citizen card's card access number,
//! wraps the transport in secure messaging, selects the PKCS#15
//! application, and performs exactly one logical operation before
//! returning the exchange to the JNI border. No channel state survives
//! the call; the next operation runs PACE again. The secure-messaging
//! layer is itself a card transport, so the reviewed public operations
//! run unchanged above it (FINEID S4-2; BSI TR-03110).

use std::sync::Mutex;

use refineid_apdu::{CardTransport, TransportOutcome};
use refineid_pace::{
    Can, OpenedByCan, PaceError, PaceSession, SmTransport, UnvalidatedCan, read_card_access,
    run_pace,
};
use refineid_pkcs15::{CertSlot, Pkcs15Error, Pkcs15Ops};
use refineid_x509::UnvalidatedCertificate;

use crate::authentication_signer::{
    AuthenticationSignFailure, AuthenticationSignature, AuthenticationSigningAlgorithm,
    AuthenticationSigningInput, authenticate_and_sign, verify_authentication_pin,
};
use crate::card_certificate::{
    CardCertificate, CertificateReadFailure, DiscoveredQualifiedCert, IntermediateCaCertificate,
    RootCaCertificate, map_pkcs15_error, read_authentication_certificate,
    read_qualified_certificate, read_qualified_certificate_with_discovery,
};
use crate::card_management::{
    CardManagementFailure, CredentialHealthAnswer, PinLengthsRead, PinManageOp, activate_card,
    decided_activation_scheme, manage_pin, probe_credential_health,
};
use crate::card_transport::CardExchangeLevel;
use crate::card_transport::{AndroidCardTransport, SingleBlockExchange};
use crate::certificate_validity::validity_start_epoch_seconds;
use crate::organization_card::{
    CardClassificationFailure, ContactlessCardKind, classify_contactless_card,
};
use crate::pin_status::{PinPreflight, PinPreflightFailure, probe_pin_preflight};
use crate::qualified_signer::{
    QualifiedCertificateSource, QualifiedSignFailure, QualifiedSignature,
    QualifiedSigningAlgorithm, QualifiedSigningInput, qualified_sign,
};
use refineid_auth::{
    ActivationReport, ActivationScheme, CardActivationNeeds, ManageOutcome, PinManageOps, PinSlot,
};

/// Coarse failures of the secure-channel front door, before any
/// operation-specific vocabulary applies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SecureChannelFailure {
    /// Card left the field during the handshake.
    CardUnavailable,
    /// The card refused the handshake; almost always a wrong CAN.
    PaceRejected,
    /// The exchange failed, desynchronized, or left state uncertain.
    Transport,
    /// A local shape or facility failure that never touched the card.
    Bridge,
    /// EF.CardAccess names an organization card, which has no CAN; the CAN
    /// was not named to it.
    OrganizationCard,
    /// EF.CardAccess names neither kind of card; no password was named to it.
    UnknownCard,
}

/// The host half of one live contactless secure-messaging session: the
/// PACE keys and the send-sequence counter, held between JNI calls for as
/// long as the reader keeps the RF field up. The card keeps its matching
/// half alive across that same field; rebuilding [`SmTransport`] from this
/// stored session on each call keeps host and card in step, so every
/// operation after the connect skips the PACE handshake and pays only a
/// cheap PKCS#15 re-select. Dropping the field (close, card removed) clears
/// the slot and the keys with it. One slot: the reader drives one card at a
/// time, and a fresh connect supersedes whatever it held.
static HELD_SESSION: Mutex<Option<PaceSession<OpenedByCan>>> = Mutex::new(None);

/// Adopt the live session for reuse by the next operation under the same
/// field. A poisoned lock silently drops the session: the next operation
/// finds no session and the holder reconnects, which is the safe outcome.
fn store_held_session(session: PaceSession<OpenedByCan>) {
    if let Ok(mut slot) = HELD_SESSION.lock() {
        *slot = Some(session);
    }
}

/// Take the live session, leaving the slot empty. The caller either rebuilds
/// the channel and stores the advanced session back, or lets it drop and the
/// keys with it.
fn take_held_session() -> Option<PaceSession<OpenedByCan>> {
    HELD_SESSION.lock().ok().and_then(|mut slot| slot.take())
}

/// Drop any held session and the keys with it. Idempotent: closing an
/// already-closed session is a no-op.
pub(crate) fn contactless_close() {
    if let Ok(mut slot) = HELD_SESSION.lock() {
        *slot = None;
    }
}

/// The latest on-card root CA certificate extracted from EF.4334.
static LAST_READ_ROOT_CA: Mutex<Option<RootCaCertificate>> = Mutex::new(None);

/// The latest on-card intermediate CA certificate extracted from EF.4336.
static LAST_READ_INTERMEDIATE_CA: Mutex<Option<IntermediateCaCertificate>> = Mutex::new(None);

pub(crate) fn get_last_read_root_ca() -> Option<RootCaCertificate> {
    LAST_READ_ROOT_CA
        .lock()
        .ok()
        .and_then(|guard| guard.clone())
}

pub(crate) fn set_last_read_root_ca(cert: Option<RootCaCertificate>) {
    if let Ok(mut guard) = LAST_READ_ROOT_CA.lock() {
        *guard = cert;
    }
}

pub(crate) fn get_last_read_intermediate_ca() -> Option<IntermediateCaCertificate> {
    LAST_READ_INTERMEDIATE_CA
        .lock()
        .ok()
        .and_then(|guard| guard.clone())
}

pub(crate) fn set_last_read_intermediate_ca(cert: Option<IntermediateCaCertificate>) {
    if let Ok(mut guard) = LAST_READ_INTERMEDIATE_CA.lock() {
        *guard = cert;
    }
}

/// Read one optional on-card CA certificate under MF. Absent/refused or
/// unparseable files are ignored (`Ok(None)`); transport, card-unavailable,
/// and secure-messaging errors propagate immediately so the session ends
/// cleanly rather than issuing further protected commands.
fn read_optional_ca_slot<T: CardTransport + Pkcs15Ops>(
    secure: &mut T,
    slot: CertSlot,
) -> Result<Option<UnvalidatedCertificate>, CertificateReadFailure> {
    match secure.read_certificate(slot) {
        Ok(cert) => Ok(Some(cert)),
        Err(
            Pkcs15Error::Status(_)
            | Pkcs15Error::Empty
            | Pkcs15Error::TooLarge
            | Pkcs15Error::InvalidData(_),
        ) => Ok(None),
        Err(error) => Err(map_pkcs15_error(error)),
    }
}

pub(crate) fn read_on_card_ca_certificates<T: CardTransport + Pkcs15Ops>(
    secure: &mut T,
) -> Result<(), CertificateReadFailure> {
    if get_last_read_root_ca().is_some() && get_last_read_intermediate_ca().is_some() {
        return Ok(());
    }
    if get_last_read_root_ca().is_none()
        && let Some(cert) = read_optional_ca_slot(secure, CertSlot::RootCa)?
        && let Ok(root_ca) = RootCaCertificate::from_unvalidated(cert)
    {
        set_last_read_root_ca(Some(root_ca));
    }
    if get_last_read_intermediate_ca().is_none()
        && let Some(cert) = read_optional_ca_slot(secure, CertSlot::IssuingCaEcc)?
        && let Ok(inter_ca) = IntermediateCaCertificate::from_unvalidated(cert)
    {
        set_last_read_intermediate_ca(Some(inter_ca));
    }
    // `read_certificate` for RootCa / IssuingCaEcc selects the MF before
    // trying the EF, so restore the PKCS#15 application even when neither
    // FINEID CA file is present (e.g., on EstEID 2025). Propagate any
    // restore failure so no subsequent PIN probe runs in the MF.
    secure.select_pkcs15_application().map_err(map_pkcs15_error)
}

/// The command of a CA certificate read that the card answered last.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CaReadStep {
    SelectMf,
    SelectFile,
    ReadBinary,
    /// The bytes read are not a certificate this core admits.
    Certificate,
}

/// What the card answered to the read of one on-card CA certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CaReadAnswer {
    NotAsked,
    Read,
    /// A step ended with the card's status word.
    Refused {
        step: CaReadStep,
        status: u16,
    },
    /// A step ended without a status word: transport, empty or malformed data.
    Failed {
        step: CaReadStep,
    },
}

/// The answers to the last unconditional read of EF.4334 and EF.4336, in
/// that order.
static LAST_CA_READ_ANSWERS: Mutex<[CaReadAnswer; CA_SLOT_COUNT]> =
    Mutex::new([CaReadAnswer::NotAsked; CA_SLOT_COUNT]);

/// The two on-card CA certificates: the root (EF.4334) and the issuing CA (EF.4336).
pub(crate) const CA_SLOT_COUNT: usize = 2;
const ROOT_CA_ANSWER_INDEX: usize = 0;
const ISSUING_CA_ANSWER_INDEX: usize = 1;

pub(crate) fn last_ca_read_answers() -> [CaReadAnswer; CA_SLOT_COUNT] {
    LAST_CA_READ_ANSWERS
        .lock()
        .map_or([CaReadAnswer::NotAsked; CA_SLOT_COUNT], |guard| *guard)
}

fn set_last_ca_read_answers(answers: [CaReadAnswer; CA_SLOT_COUNT]) {
    if let Ok(mut guard) = LAST_CA_READ_ANSWERS.lock() {
        *guard = answers;
    }
}

fn ca_step_answer<E>(step: CaReadStep, error: &Pkcs15Error<E>) -> CaReadAnswer {
    match error {
        Pkcs15Error::Status(status) => CaReadAnswer::Refused {
            step,
            status: status.as_u16(),
        },
        _ => CaReadAnswer::Failed { step },
    }
}

/// One CA certificate under the MF, step by step so a refusal names its
/// command: SELECT MF, SELECT of the file, READ BINARY.
fn read_ca_slot<T: CardTransport + Pkcs15Ops>(
    secure: &mut T,
    slot: CertSlot,
) -> Result<UnvalidatedCertificate, CaReadAnswer> {
    secure
        .select_mf()
        .map_err(|error| ca_step_answer(CaReadStep::SelectMf, &error))?;
    secure
        .select_ef(slot.fid())
        .map_err(|error| ca_step_answer(CaReadStep::SelectFile, &error))?;
    secure
        .read_binary_der_object(slot.label())
        .map(UnvalidatedCertificate::new)
        .map_err(|error| ca_step_answer(CaReadStep::ReadBinary, &error))
}

/// Read EF.4334 and EF.4336 whatever is cached, keep each that parses as a
/// CA certificate as the last read, and record and return what the card
/// answered, root first. Used where the caller knows the cache holds no
/// chain for the card at hand.
pub(crate) fn refresh_on_card_ca_certificates<T: CardTransport + Pkcs15Ops>(
    secure: &mut T,
) -> [CaReadAnswer; CA_SLOT_COUNT] {
    let root = match read_ca_slot(secure, CertSlot::RootCa) {
        Ok(cert) => match RootCaCertificate::from_unvalidated(cert) {
            Ok(root_ca) => {
                set_last_read_root_ca(Some(root_ca));
                CaReadAnswer::Read
            }
            Err(_) => CaReadAnswer::Failed {
                step: CaReadStep::Certificate,
            },
        },
        Err(answer) => answer,
    };
    let issuing = match read_ca_slot(secure, CertSlot::IssuingCaEcc) {
        Ok(cert) => match IntermediateCaCertificate::from_unvalidated(cert) {
            Ok(issuing_ca) => {
                set_last_read_intermediate_ca(Some(issuing_ca));
                CaReadAnswer::Read
            }
            Err(_) => CaReadAnswer::Failed {
                step: CaReadStep::Certificate,
            },
        },
        Err(answer) => answer,
    };
    let mut answers = [CaReadAnswer::NotAsked; CA_SLOT_COUNT];
    answers[ROOT_CA_ANSWER_INDEX] = root;
    answers[ISSUING_CA_ANSWER_INDEX] = issuing;
    set_last_ca_read_answers(answers);
    answers
}

pub(crate) enum ContactlessOpenOutcome {
    Ready(CardCertificate, PinPreflight),
    /// The card still awaits activation: its scheme, and which PINs. Its
    /// certificate is read for the scheme alone and is not returned.
    ActivationRequired(ActivationScheme, CardActivationNeeds),
    Failure(CertificateReadFailure),
}

/// The first-tap classification, inside the secure channel (FINEID S4-1
/// section 4.6): the core decides the scheme from the card's resolved
/// credential numbering and the validity start of the authentication
/// certificate already read, and the needs come from the card by
/// counter-safe probes alone. An organization card takes section 4.6.1
/// whatever the date. A citizen card whose validity start cannot be read
/// gets no activation decision and is opened as an activated card; a card
/// the probes cannot answer for is treated the same, so a transient fault
/// never routes an activated card to activation.
fn activation_needs<T: CardTransport>(
    transport: &mut T,
    certificate: &CardCertificate,
) -> Option<(ActivationScheme, CardActivationNeeds)> {
    let validity_start = validity_start_epoch_seconds(certificate.der().as_bytes());
    let scheme = decided_activation_scheme(transport, validity_start)?;
    let needs = transport.activation_needs(scheme).ok()?;
    needs.any().then_some((scheme, needs))
}

/// The open sequence after the PKCS#15 selection: the authentication
/// certificate, then the activation classification from it, then, for a
/// card that awaits no activation, the on-card CA certificates and the
/// counter-safe PIN1 preflight. A card awaiting activation returns no
/// identity.
fn open_selected<T>(secure: &mut T) -> ContactlessOpenOutcome
where
    T: CardTransport + Pkcs15Ops,
{
    let certificate = match read_authentication_certificate(secure) {
        Ok(certificate) => certificate,
        Err(failure) => return ContactlessOpenOutcome::Failure(failure),
    };
    if let Some((scheme, needs)) = activation_needs(secure, &certificate) {
        return ContactlessOpenOutcome::ActivationRequired(scheme, needs);
    }
    if let Err(failure) = read_on_card_ca_certificates(secure) {
        return ContactlessOpenOutcome::Failure(failure);
    }
    match probe_pin_preflight(secure, PinSlot::Pin1) {
        Ok(preflight) => ContactlessOpenOutcome::Ready(certificate, preflight),
        Err(failure) => ContactlessOpenOutcome::Failure(open_preflight_failure(failure)),
    }
}

/// The persistent-session opener. One PACE handshake, then the PKCS#15
/// selection, authentication-certificate read, and counter-safe PIN1
/// preflight inside the same secure-messaging session. On full success the
/// live secure-messaging session (keys and send-sequence counter) is
/// retained, so the operation that follows reuses this channel instead of
/// running PACE a second time. A failed open retains nothing and the holder
/// reconnects.
pub(crate) fn contactless_connect<Exchange: SingleBlockExchange>(
    transport: AndroidCardTransport<Exchange>,
    can_bytes: Vec<u8>,
) -> (ContactlessOpenOutcome, Exchange) {
    // A fresh connect supersedes any session a prior card left behind.
    contactless_close();
    let (outcome, transport, session) = match open_secure_channel(transport, can_bytes) {
        Ok(mut secure) => {
            let outcome = match secure.select_pkcs15_application().map_err(map_pkcs15_error) {
                Err(failure) => ContactlessOpenOutcome::Failure(failure),
                Ok(()) => open_selected(&mut secure),
            };
            let (transport, session) = secure.into_parts();
            (outcome, transport, Some(session))
        }
        Err((exchange, failure)) => (
            ContactlessOpenOutcome::Failure(certificate_channel_failure(failure)),
            AndroidCardTransport::new(exchange, CardExchangeLevel::Apdu),
            None,
        ),
    };

    if matches!(
        outcome,
        ContactlessOpenOutcome::Ready(_, _) | ContactlessOpenOutcome::ActivationRequired(..)
    ) && let Some(session) = session
    {
        store_held_session(session);
    }
    (outcome, transport.into_exchange())
}

/// One authentication signature inside `channel`. The PIN1 is zeroized on
/// every path that stops before the reviewed signer consumes it.
pub(crate) fn contactless_authenticate_and_sign<Exchange: SingleBlockExchange>(
    transport: AndroidCardTransport<Exchange>,
    channel: ContactlessChannel,
    algorithm: AuthenticationSigningAlgorithm,
    mut pin_bytes: Vec<u8>,
    input: AuthenticationSigningInput<'_>,
) -> (
    Result<AuthenticationSignature, AuthenticationSignFailure>,
    Exchange,
) {
    match open_contactless_channel(transport, channel) {
        Ok(mut open) => {
            let result = authenticate_and_sign(&mut open.secure, algorithm, pin_bytes, input);
            (result, close_contactless_channel(open))
        }
        Err((failure, exchange)) => {
            pin_bytes.fill(0);
            let failure = match failure {
                ChannelOpenFailure::Handshake(failure) => sign_channel_failure(failure),
                ChannelOpenFailure::NoHeldSession => AuthenticationSignFailure::CardUnavailable,
                ChannelOpenFailure::Selection(error) => sign_selection_failure(error),
            };
            (Err(failure), exchange)
        }
    }
}

/// Verify PIN1 on the retained secure channel and preserve its advanced state.
pub(crate) fn contactless_verify_pin1_on_session<Exchange: SingleBlockExchange>(
    transport: AndroidCardTransport<Exchange>,
    mut pin_bytes: Vec<u8>,
) -> (Result<(), AuthenticationSignFailure>, Exchange) {
    let Some(session) = take_held_session() else {
        pin_bytes.fill(0);
        return (
            Err(AuthenticationSignFailure::CardUnavailable),
            transport.into_exchange(),
        );
    };
    let mut secure = SmTransport::new(transport, session);
    if let Err(error) = secure.select_pkcs15_application() {
        pin_bytes.fill(0);
        return (
            Err(sign_selection_failure(error)),
            secure.into_inner().into_exchange(),
        );
    }
    let result = verify_authentication_pin(&mut secure, pin_bytes);
    let (transport, session) = secure.into_parts();
    store_held_session(session);
    (result, transport.into_exchange())
}

/// Serve the qualified-certificate read across the PACE secure channel.
/// Secure messaging is itself a card transport, so the reviewed
/// EF.4332 read runs unchanged above it, exactly as on the wired path.
impl<T: CardTransport> QualifiedCertificateSource for SmTransport<T, OpenedByCan> {
    fn read_qualified_certificate_for_signing(
        &mut self,
    ) -> Result<CardCertificate, CertificateReadFailure> {
        read_qualified_certificate(self)
    }

    fn read_qualified_certificate_for_signing_with_discovery(
        &mut self,
    ) -> Result<DiscoveredQualifiedCert, CertificateReadFailure> {
        read_qualified_certificate_with_discovery(self, false)
    }
}

/// The qualified-certificate read inside `channel`. The read leaves
/// EF.4332 selected; the next operation re-selects the PKCS#15
/// application, so no authentication context has to be restored here.
pub(crate) fn contactless_read_qualified_certificate<Exchange: SingleBlockExchange>(
    transport: AndroidCardTransport<Exchange>,
    channel: ContactlessChannel,
) -> (Result<CardCertificate, CertificateReadFailure>, Exchange) {
    match open_contactless_channel(transport, channel) {
        Ok(mut open) => {
            let result = read_qualified_certificate(&mut open.secure);
            (result, close_contactless_channel(open))
        }
        Err((failure, exchange)) => {
            let failure = match failure {
                ChannelOpenFailure::Handshake(failure) => certificate_channel_failure(failure),
                ChannelOpenFailure::NoHeldSession => CertificateReadFailure::CardUnavailable,
                ChannelOpenFailure::Selection(error) => map_pkcs15_error(error),
            };
            (Err(failure), exchange)
        }
    }
}

/// The counter-safe PIN2 preflight inside `channel`. The session CAN was
/// proven at connect, so a channel refusal here folds to a transport
/// anomaly, not a CAN fault.
pub(crate) fn contactless_probe_pin2<Exchange: SingleBlockExchange>(
    transport: AndroidCardTransport<Exchange>,
    channel: ContactlessChannel,
) -> (Result<PinPreflight, PinPreflightFailure>, Exchange) {
    match open_contactless_channel(transport, channel) {
        Ok(mut open) => {
            let result = probe_pin_preflight(&mut open.secure, PinSlot::Pin2);
            (result, close_contactless_channel(open))
        }
        Err((failure, exchange)) => {
            let failure = match failure {
                ChannelOpenFailure::Handshake(failure) => pin2_channel_failure(failure),
                ChannelOpenFailure::NoHeldSession => PinPreflightFailure::CardUnavailable,
                ChannelOpenFailure::Selection(error) => pin2_selection_failure(error),
            };
            (Err(failure), exchange)
        }
    }
}

/// One qualified signature inside `channel`. The PIN2 is zeroized on
/// every path that stops before the reviewed signer consumes it.
pub(crate) fn contactless_qualified_sign<Exchange: SingleBlockExchange>(
    transport: AndroidCardTransport<Exchange>,
    channel: ContactlessChannel,
    algorithm: QualifiedSigningAlgorithm,
    mut pin_bytes: Vec<u8>,
    input: QualifiedSigningInput<'_>,
    expected_certificate: &[u8],
) -> (Result<QualifiedSignature, QualifiedSignFailure>, Exchange) {
    match open_contactless_channel(transport, channel) {
        Ok(mut open) => {
            let result = qualified_sign(
                &mut open.secure,
                algorithm,
                pin_bytes,
                input,
                expected_certificate,
            );
            (result, close_contactless_channel(open))
        }
        Err((failure, exchange)) => {
            pin_bytes.fill(0);
            let failure = match failure {
                ChannelOpenFailure::Handshake(failure) => qualified_channel_failure(failure),
                ChannelOpenFailure::NoHeldSession => QualifiedSignFailure::CardUnavailable,
                ChannelOpenFailure::Selection(error) => qualified_selection_failure(error),
            };
            (Err(failure), exchange)
        }
    }
}

/// The secure channel one contactless operation runs in.
pub(crate) enum ContactlessChannel {
    /// A fresh PACE handshake with this card access number, dropped after
    /// the operation.
    Pace(Vec<u8>),
    /// The session a prior `contactless_connect` left open, kept for the
    /// next operation under the same field.
    HeldSession,
}

/// A card access number not consumed by a handshake is wiped with the
/// channel.
impl Drop for ContactlessChannel {
    fn drop(&mut self) {
        if let Self::Pace(can_bytes) = self {
            can_bytes.fill(0);
        }
    }
}

/// Which PIN a change or unblock sets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ManagedPin {
    Pin1,
    Pin2,
}

/// An open contactless channel, selected on the PKCS#15 application, and
/// whether its session is kept after the operation.
struct OpenContactlessChannel<Exchange: SingleBlockExchange> {
    secure: SmTransport<AndroidCardTransport<Exchange>, OpenedByCan>,
    keeps_session: bool,
}

/// The error of the secure-messaging transport over the Android exchange.
type SecureTransportError<Exchange> =
    <SmTransport<AndroidCardTransport<Exchange>, OpenedByCan> as CardTransport>::Error;

/// Why a contactless channel did not open; each operation maps it onto
/// its own failure vocabulary.
enum ChannelOpenFailure<E> {
    /// The PACE handshake failed.
    Handshake(SecureChannelFailure),
    /// No session is held: never connected, or the field dropped.
    NoHeldSession,
    /// The PKCS#15 re-select inside the channel failed.
    Selection(Pkcs15Error<E>),
}

/// Open `channel` and select the PKCS#15 application inside it. Every
/// command of the operation then runs inside secure messaging: a card
/// opened under PACE refuses a plain command and ends its channel. A
/// failed re-select drops a held session so the holder reconnects. On
/// failure the exchange is handed back so the JNI border can inspect it.
fn open_contactless_channel<Exchange: SingleBlockExchange>(
    transport: AndroidCardTransport<Exchange>,
    channel: ContactlessChannel,
) -> Result<
    OpenContactlessChannel<Exchange>,
    (ChannelOpenFailure<SecureTransportError<Exchange>>, Exchange),
> {
    let mut channel = channel;
    let (mut secure, keeps_session) = match &mut channel {
        ContactlessChannel::Pace(can_bytes) => {
            match open_secure_channel(transport, core::mem::take(can_bytes)) {
                Ok(secure) => (secure, false),
                Err((exchange, failure)) => {
                    return Err((ChannelOpenFailure::Handshake(failure), exchange));
                }
            }
        }
        ContactlessChannel::HeldSession => {
            let Some(session) = take_held_session() else {
                return Err((ChannelOpenFailure::NoHeldSession, transport.into_exchange()));
            };
            (SmTransport::new(transport, session), true)
        }
    };
    match secure.select_pkcs15_application() {
        Ok(()) => Ok(OpenContactlessChannel {
            secure,
            keeps_session,
        }),
        Err(error) => Err((
            ChannelOpenFailure::Selection(error),
            secure.into_inner().into_exchange(),
        )),
    }
}

/// End the operation: keep a held session for the next operation under
/// the same field, drop a one-shot one, and hand the exchange back.
fn close_contactless_channel<Exchange: SingleBlockExchange>(
    channel: OpenContactlessChannel<Exchange>,
) -> Exchange {
    let (transport, session) = channel.secure.into_parts();
    if channel.keeps_session {
        store_held_session(session);
    }
    transport.into_exchange()
}

/// A channel that did not open, in the management vocabulary.
fn management_open_failure<E>(failure: ChannelOpenFailure<E>) -> CardManagementFailure {
    match failure {
        ChannelOpenFailure::Handshake(failure) => management_channel_failure(failure),
        ChannelOpenFailure::NoHeldSession => CardManagementFailure::CardUnavailable,
        ChannelOpenFailure::Selection(error) => management_selection_failure(error),
    }
}

/// The credential health probe inside `channel`, with the card's PIN and
/// PUK lengths when `lengths_read` asks for them.
pub(crate) fn contactless_probe_credential_health<Exchange: SingleBlockExchange>(
    transport: AndroidCardTransport<Exchange>,
    channel: ContactlessChannel,
    lengths_read: PinLengthsRead,
) -> (
    Result<CredentialHealthAnswer, CardManagementFailure>,
    Exchange,
) {
    match open_contactless_channel(transport, channel) {
        Ok(mut open) => {
            let result = probe_credential_health(&mut open.secure, lengths_read);
            (result, close_contactless_channel(open))
        }
        Err((failure, exchange)) => (Err(management_open_failure(failure)), exchange),
    }
}

/// Run `op` inside `channel`, presenting `first_bytes` and setting
/// `new_bytes`.
pub(crate) fn contactless_manage_pin<Exchange: SingleBlockExchange>(
    transport: AndroidCardTransport<Exchange>,
    channel: ContactlessChannel,
    op: PinManageOp,
    mut first_bytes: Vec<u8>,
    mut new_bytes: Vec<u8>,
) -> (Result<ManageOutcome, CardManagementFailure>, Exchange) {
    match open_contactless_channel(transport, channel) {
        Ok(mut open) => {
            let result = manage_pin(&mut open.secure, op, first_bytes, new_bytes);
            (result, close_contactless_channel(open))
        }
        Err((failure, exchange)) => {
            first_bytes.fill(0);
            new_bytes.fill(0);
            (Err(management_open_failure(failure)), exchange)
        }
    }
}

/// Card activation inside `channel`, under the scheme `scheme_byte` names.
pub(crate) fn contactless_activate_card<Exchange: SingleBlockExchange>(
    transport: AndroidCardTransport<Exchange>,
    channel: ContactlessChannel,
    scheme_byte: u8,
    mut code_bytes: Vec<u8>,
    mut new_pin1_bytes: Option<Vec<u8>>,
    mut new_pin2_bytes: Option<Vec<u8>>,
) -> (Result<ActivationReport, CardManagementFailure>, Exchange) {
    match open_contactless_channel(transport, channel) {
        Ok(mut open) => {
            let result = activate_card(
                &mut open.secure,
                scheme_byte,
                code_bytes,
                new_pin1_bytes,
                new_pin2_bytes,
            );
            (result, close_contactless_channel(open))
        }
        Err((failure, exchange)) => {
            code_bytes.fill(0);
            for bytes in [new_pin1_bytes.as_mut(), new_pin2_bytes.as_mut()]
                .into_iter()
                .flatten()
            {
                bytes.fill(0);
            }
            (Err(management_open_failure(failure)), exchange)
        }
    }
}

/// Reconstruct the typed CAN and run the PACE handshake. On failure the
/// exchange is handed back so the JNI border can inspect it.
fn open_secure_channel<Exchange: SingleBlockExchange>(
    mut transport: AndroidCardTransport<Exchange>,
    can_bytes: Vec<u8>,
) -> Result<
    SmTransport<AndroidCardTransport<Exchange>, OpenedByCan>,
    (Exchange, SecureChannelFailure),
> {
    let Some(can) = reconstruct_can(can_bytes) else {
        return Err((transport.into_exchange(), SecureChannelFailure::Bridge));
    };
    if let Err(failure) = abort_stale_secure_messaging(&mut transport) {
        return Err((transport.into_exchange(), failure));
    }
    // The PACE suite and its domain parameter come from EF.CardAccess in
    // the master file, read in plain before the handshake, and so does the
    // card's kind. The CAN is named only to a card that lists a citizen
    // card's suite: an organization card has no CAN reference to take it.
    let card_access = match read_card_access(&mut transport) {
        Ok(card_access) => card_access,
        Err(error) => {
            let failure = map_pace_error(&error);
            return Err((transport.into_exchange(), failure));
        }
    };
    match classify_contactless_card(&mut transport, &card_access) {
        Ok(Some(ContactlessCardKind::Personal)) => {}
        Ok(Some(ContactlessCardKind::Organization)) => {
            return Err((
                transport.into_exchange(),
                SecureChannelFailure::OrganizationCard,
            ));
        }
        Ok(None) => {
            return Err((transport.into_exchange(), SecureChannelFailure::UnknownCard));
        }
        Err(failure) => {
            let mapped = match failure {
                CardClassificationFailure::CardUnavailable => SecureChannelFailure::CardUnavailable,
                CardClassificationFailure::Transport => SecureChannelFailure::Transport,
                CardClassificationFailure::Bridge => SecureChannelFailure::Bridge,
            };
            return Err((transport.into_exchange(), mapped));
        }
    }
    // Every channel here is opened by the CAN, so the PIN commands on it
    // floor on the header-only VERIFY. An organization card's channels carry
    // their own counter record and live in `organization_card`.
    match run_pace(&mut transport, &card_access, &can) {
        Ok(session) => Ok(SmTransport::new(transport, session)),
        Err(error) => {
            let failure = map_pace_error(&error);
            Err((transport.into_exchange(), failure))
        }
    }
}

/// Return a connection possibly left inside an earlier secure-messaging
/// session to plain state before the handshake.
///
/// ISO 7816-4 terminates a secure-messaging session when a plain APDU
/// arrives, and the card may reject that terminating command with a
/// status word (observed on the production FINEID card: the first plain
/// command after a completed session is refused, the next is processed
/// in plain). One replay-safe, credential-free SELECT MF absorbs that
/// termination deterministically; its status word is deliberately not
/// interpreted, and only transport-level faults stop the open.
fn abort_stale_secure_messaging<T: CardTransport>(
    transport: &mut T,
) -> Result<(), SecureChannelFailure> {
    match transport.select_mf() {
        Ok(()) | Err(Pkcs15Error::Status(_)) => Ok(()),
        Err(Pkcs15Error::Outcome(TransportOutcome::NoCard | TransportOutcome::ReaderRemoved)) => {
            Err(SecureChannelFailure::CardUnavailable)
        }
        Err(
            Pkcs15Error::Transport(_)
            | Pkcs15Error::Outcome(
                TransportOutcome::TimeoutUnknownState
                | TransportOutcome::CardReset
                | TransportOutcome::ProtocolDesync
                | TransportOutcome::Response(_),
            ),
        ) => Err(SecureChannelFailure::Transport),
        Err(
            Pkcs15Error::Aid(_)
            | Pkcs15Error::Command(_)
            | Pkcs15Error::Empty
            | Pkcs15Error::TooLarge
            | Pkcs15Error::InvalidData(_),
        ) => Err(SecureChannelFailure::Bridge),
    }
}

/// Rebuild the typed CAN from its owned digit bytes; the Kotlin entry
/// gate makes a local shape failure a bridge fault, not a card outcome.
fn reconstruct_can(can_bytes: Vec<u8>) -> Option<Can> {
    let text = match String::from_utf8(can_bytes) {
        Ok(text) => text,
        Err(error) => {
            let mut bytes = error.into_bytes();
            bytes.fill(0);
            return None;
        }
    };
    Can::reconstruct(UnvalidatedCan::from_owned_text(text)).ok()
}

fn map_pace_error<E>(error: &PaceError<E>) -> SecureChannelFailure {
    match error {
        PaceError::Outcome(TransportOutcome::NoCard | TransportOutcome::ReaderRemoved) => {
            SecureChannelFailure::CardUnavailable
        }
        PaceError::Status(_, _) | PaceError::AuthMismatch => SecureChannelFailure::PaceRejected,
        PaceError::Transport(_)
        | PaceError::Outcome(
            TransportOutcome::TimeoutUnknownState
            | TransportOutcome::CardReset
            | TransportOutcome::ProtocolDesync
            | TransportOutcome::Response(_),
        )
        | PaceError::Ber(_)
        | PaceError::UnexpectedResponse(_)
        | PaceError::InvalidPoint
        | PaceError::ReflectedKey => SecureChannelFailure::Transport,
        PaceError::CardAccessRead(error) => card_access_read_failure(error),
        PaceError::CardAccess(_) | PaceError::NoSupportedSuite => SecureChannelFailure::Transport,
        // The PIN and PUK outcomes answer a PIN or PUK password, which
        // this CAN channel never sends.
        PaceError::RetryFloor(_)
        | PaceError::PasswordDeactivated
        | PaceError::WrongPin { .. }
        | PaceError::WrongPuk { .. }
        | PaceError::Encoding
        | PaceError::Random(_) => SecureChannelFailure::Bridge,
    }
}

fn card_access_read_failure<E>(error: &Pkcs15Error<E>) -> SecureChannelFailure {
    match error {
        Pkcs15Error::Outcome(TransportOutcome::NoCard | TransportOutcome::ReaderRemoved) => {
            SecureChannelFailure::CardUnavailable
        }
        Pkcs15Error::Transport(_)
        | Pkcs15Error::Status(_)
        | Pkcs15Error::Empty
        | Pkcs15Error::TooLarge
        | Pkcs15Error::InvalidData(_)
        | Pkcs15Error::Outcome(
            TransportOutcome::TimeoutUnknownState
            | TransportOutcome::CardReset
            | TransportOutcome::ProtocolDesync
            | TransportOutcome::Response(_),
        ) => SecureChannelFailure::Transport,
        Pkcs15Error::Aid(_) | Pkcs15Error::Command(_) => SecureChannelFailure::Bridge,
    }
}

fn certificate_channel_failure(failure: SecureChannelFailure) -> CertificateReadFailure {
    match failure {
        SecureChannelFailure::CardUnavailable => CertificateReadFailure::CardUnavailable,
        SecureChannelFailure::PaceRejected => CertificateReadFailure::PaceRejected,
        SecureChannelFailure::Transport => CertificateReadFailure::Transport,
        SecureChannelFailure::Bridge => CertificateReadFailure::Bridge,
        SecureChannelFailure::OrganizationCard => CertificateReadFailure::OrganizationCard,
        SecureChannelFailure::UnknownCard => CertificateReadFailure::Rejected,
    }
}

/// Preflight failures inside the opened channel fold onto the open
/// reply's shared failure vocabulary.
fn open_preflight_failure(failure: PinPreflightFailure) -> CertificateReadFailure {
    match failure {
        PinPreflightFailure::CardUnavailable => CertificateReadFailure::CardUnavailable,
        PinPreflightFailure::Transport => CertificateReadFailure::Transport,
        PinPreflightFailure::Bridge => CertificateReadFailure::Bridge,
    }
}

fn sign_channel_failure(failure: SecureChannelFailure) -> AuthenticationSignFailure {
    match failure {
        SecureChannelFailure::CardUnavailable => AuthenticationSignFailure::CardUnavailable,
        SecureChannelFailure::PaceRejected => AuthenticationSignFailure::PaceRejected,
        SecureChannelFailure::Transport
        | SecureChannelFailure::OrganizationCard
        | SecureChannelFailure::UnknownCard => AuthenticationSignFailure::Transport,
        SecureChannelFailure::Bridge => AuthenticationSignFailure::Bridge,
    }
}

pub(crate) fn sign_selection_failure<E>(error: Pkcs15Error<E>) -> AuthenticationSignFailure {
    match error {
        Pkcs15Error::Outcome(TransportOutcome::NoCard | TransportOutcome::ReaderRemoved) => {
            AuthenticationSignFailure::CardUnavailable
        }
        Pkcs15Error::Aid(_) | Pkcs15Error::Command(_) => AuthenticationSignFailure::Bridge,
        Pkcs15Error::Status(_)
        | Pkcs15Error::Transport(_)
        | Pkcs15Error::Outcome(_)
        | Pkcs15Error::Empty
        | Pkcs15Error::TooLarge
        | Pkcs15Error::InvalidData(_) => AuthenticationSignFailure::Transport,
    }
}

/// The session CAN was proven at connect, so a PACE refusal on this
/// later probe is a transport anomaly rather than a holder-facing fault.
fn pin2_channel_failure(failure: SecureChannelFailure) -> PinPreflightFailure {
    match failure {
        SecureChannelFailure::CardUnavailable => PinPreflightFailure::CardUnavailable,
        SecureChannelFailure::PaceRejected
        | SecureChannelFailure::Transport
        | SecureChannelFailure::OrganizationCard
        | SecureChannelFailure::UnknownCard => PinPreflightFailure::Transport,
        SecureChannelFailure::Bridge => PinPreflightFailure::Bridge,
    }
}

fn pin2_selection_failure<E>(error: Pkcs15Error<E>) -> PinPreflightFailure {
    match error {
        Pkcs15Error::Outcome(TransportOutcome::NoCard | TransportOutcome::ReaderRemoved) => {
            PinPreflightFailure::CardUnavailable
        }
        Pkcs15Error::Aid(_) | Pkcs15Error::Command(_) => PinPreflightFailure::Bridge,
        Pkcs15Error::Status(_)
        | Pkcs15Error::Transport(_)
        | Pkcs15Error::Outcome(_)
        | Pkcs15Error::Empty
        | Pkcs15Error::TooLarge
        | Pkcs15Error::InvalidData(_) => PinPreflightFailure::Transport,
    }
}

fn management_channel_failure(failure: SecureChannelFailure) -> CardManagementFailure {
    match failure {
        SecureChannelFailure::CardUnavailable => CardManagementFailure::CardUnavailable,
        SecureChannelFailure::PaceRejected => CardManagementFailure::PaceRejected,
        SecureChannelFailure::Transport
        | SecureChannelFailure::OrganizationCard
        | SecureChannelFailure::UnknownCard => CardManagementFailure::TransportError,
        SecureChannelFailure::Bridge => CardManagementFailure::BridgeError,
    }
}

fn management_selection_failure<E>(error: Pkcs15Error<E>) -> CardManagementFailure {
    match error {
        Pkcs15Error::Outcome(TransportOutcome::NoCard | TransportOutcome::ReaderRemoved) => {
            CardManagementFailure::CardUnavailable
        }
        Pkcs15Error::Aid(_) | Pkcs15Error::Command(_) => CardManagementFailure::BridgeError,
        Pkcs15Error::Status(_)
        | Pkcs15Error::Transport(_)
        | Pkcs15Error::Outcome(_)
        | Pkcs15Error::Empty
        | Pkcs15Error::TooLarge
        | Pkcs15Error::InvalidData(_) => CardManagementFailure::TransportError,
    }
}

/// A channel refusal folds to a transport anomaly: qualified signing
/// carries no CAN-facing outcome, and the session CAN was already proven.
fn qualified_channel_failure(failure: SecureChannelFailure) -> QualifiedSignFailure {
    match failure {
        SecureChannelFailure::CardUnavailable => QualifiedSignFailure::CardUnavailable,
        SecureChannelFailure::PaceRejected
        | SecureChannelFailure::Transport
        | SecureChannelFailure::OrganizationCard
        | SecureChannelFailure::UnknownCard => QualifiedSignFailure::Transport,
        SecureChannelFailure::Bridge => QualifiedSignFailure::Bridge,
    }
}

fn qualified_selection_failure<E>(error: Pkcs15Error<E>) -> QualifiedSignFailure {
    match error {
        Pkcs15Error::Outcome(TransportOutcome::NoCard | TransportOutcome::ReaderRemoved) => {
            QualifiedSignFailure::CardUnavailable
        }
        Pkcs15Error::Aid(_) | Pkcs15Error::Command(_) => QualifiedSignFailure::Bridge,
        Pkcs15Error::Status(_)
        | Pkcs15Error::Transport(_)
        | Pkcs15Error::Outcome(_)
        | Pkcs15Error::Empty
        | Pkcs15Error::TooLarge
        | Pkcs15Error::InvalidData(_) => QualifiedSignFailure::Transport,
    }
}

#[cfg(test)]
mod tests {
    use refineid_apdu::{StatusWord, TransportOutcome};
    use refineid_pace::PaceError;
    use refineid_pkcs15::Pkcs15Error;

    use super::{
        ContactlessChannel, ContactlessOpenOutcome, SecureChannelFailure,
        contactless_activate_card, contactless_authenticate_and_sign, contactless_close,
        contactless_connect, contactless_manage_pin, contactless_probe_credential_health,
        contactless_probe_pin2, contactless_qualified_sign, contactless_read_qualified_certificate,
        map_pace_error, open_preflight_failure, pin2_channel_failure, qualified_channel_failure,
        reconstruct_can, sign_channel_failure, sign_selection_failure,
    };
    use crate::authentication_signer::{
        AuthenticationSignFailure, AuthenticationSigningAlgorithm, AuthenticationSigningInput,
    };
    use crate::card_certificate::CertificateReadFailure;
    use crate::card_management::{
        ACTIVATION_SCHEME_PUK, CardManagementFailure, PinLengthsRead, PinManageOp,
    };
    use crate::card_transport::{
        AndroidCardTransport, CardExchangeLevel, SingleBlockExchange, SingleExchangeOutcome,
    };
    use crate::pin_status::PinPreflightFailure;
    use crate::qualified_signer::{
        QualifiedSignFailure, QualifiedSigningAlgorithm, QualifiedSigningInput,
    };

    // A syntactically valid but meaningless CAN for shape tests only;
    // never a real card value.
    const SYNTHETIC_CAN_DIGITS: &[u8] = b"000000";
    const NON_DIGIT_CAN: &[u8] = b"00000A";
    const SHORT_CAN: &[u8] = b"00000";

    const SYNTHETIC_PIN1: &[u8] = b"1357";
    const SYNTHETIC_NEW_PIN1: &[u8] = b"2468";
    const SYNTHETIC_PUK: &[u8] = b"97531864";

    /// Counts every block it is asked to move and answers none.
    #[derive(Default)]
    struct CountingExchange {
        blocks: usize,
    }

    impl SingleBlockExchange for CountingExchange {
        fn exchange_public(&mut self, _block: &[u8]) -> SingleExchangeOutcome {
            self.blocks += 1;
            SingleExchangeOutcome::NoCard
        }

        fn exchange_credential(&mut self, _block: &[u8]) -> SingleExchangeOutcome {
            self.blocks += 1;
            SingleExchangeOutcome::NoCard
        }
    }

    fn transport() -> AndroidCardTransport<CountingExchange> {
        AndroidCardTransport::new(CountingExchange::default(), CardExchangeLevel::Apdu)
    }

    #[test]
    fn management_without_a_held_session_sends_nothing() {
        contactless_close();
        let unavailable = Err(CardManagementFailure::CardUnavailable);

        let (health, exchange) = contactless_probe_credential_health(
            transport(),
            ContactlessChannel::HeldSession,
            PinLengthsRead::Read,
        );
        assert!(matches!(
            health,
            Err(CardManagementFailure::CardUnavailable)
        ));
        assert_eq!(exchange.blocks, 0);

        let (change, exchange) = contactless_manage_pin(
            transport(),
            ContactlessChannel::HeldSession,
            PinManageOp::ChangePin1,
            SYNTHETIC_PIN1.to_vec(),
            SYNTHETIC_NEW_PIN1.to_vec(),
        );
        assert_eq!(change, unavailable);
        assert_eq!(exchange.blocks, 0);

        let (unblock, exchange) = contactless_manage_pin(
            transport(),
            ContactlessChannel::HeldSession,
            PinManageOp::UnblockPin1,
            SYNTHETIC_PUK.to_vec(),
            SYNTHETIC_NEW_PIN1.to_vec(),
        );
        assert_eq!(unblock, unavailable);
        assert_eq!(exchange.blocks, 0);

        let (activation, exchange) = contactless_activate_card(
            transport(),
            ContactlessChannel::HeldSession,
            ACTIVATION_SCHEME_PUK,
            SYNTHETIC_PUK.to_vec(),
            Some(SYNTHETIC_NEW_PIN1.to_vec()),
            None,
        );
        assert_eq!(activation, Err(CardManagementFailure::CardUnavailable));
        assert_eq!(exchange.blocks, 0);
    }

    /// Answers EF.CardAccess with `file`, in the clear, and records every
    /// block. `MSE:Set AT` answers according to `can_status` and
    /// `org_pin1_status`; `GENERAL AUTHENTICATE` is refused so the test stops
    /// at the first handshake round.
    struct CardAccessExchange {
        file: Vec<u8>,
        can_status: [u8; 2],
        org_pin1_status: [u8; 2],
        blocks: Vec<Vec<u8>>,
    }

    const INS_SELECT: u8 = 0xA4;
    const INS_READ_BINARY: u8 = 0xB0;
    const INS_MSE: u8 = 0x22;
    const INS_GENERAL_AUTHENTICATE: u8 = 0x86;
    const INS_INDEX: usize = 1;
    const P1_INDEX: usize = 2;
    const P2_INDEX: usize = 3;
    const LE_MAX_READ: usize = 256;
    const SW_SUCCESS: [u8; 2] = StatusWord::Success.as_u16().to_be_bytes();
    const SW_REFERENCE_NOT_FOUND: [u8; 2] =
        StatusWord::ReferenceDataNotFound.as_u16().to_be_bytes();
    const SW_FILE_NOT_FOUND: [u8; 2] = StatusWord::FileNotFound.as_u16().to_be_bytes();
    const TAG_OID: u8 = 0x06;
    const TAG_INTEGER: u8 = 0x02;
    const TAG_SEQUENCE: u8 = 0x30;
    const TAG_SET: u8 = 0x31;
    const PACE_VERSION: u8 = 2;
    /// `id-PACE-ECDH-GM-AES-CBC-CMAC-256` (BSI TR-03110-3 section A.1.1.1).
    const ID_PACE_GM_256: [u8; 10] = [0x04, 0x00, 0x7F, 0x00, 0x07, 0x02, 0x02, 0x04, 0x02, 0x04];
    /// Password-reference object naming the CAN (BSI TR-03110-3 section B.14.1).
    const MSE_NAMES_CAN: [u8; 3] = [0x83, 0x01, 0x02];
    /// Password-reference object naming organizational PIN 1 (FINEID S4-2 v4.0 section 4.2).
    const MSE_NAMES_ORG_PIN1: [u8; 3] = [0x83, 0x01, 0x03];
    /// Password-reference object naming organizational PUK (FINEID S4-2 v4.0 section 4.3).
    const MSE_NAMES_ORG_PUK: [u8; 3] = [0x83, 0x01, 0x12];

    impl SingleBlockExchange for CardAccessExchange {
        fn exchange_public(&mut self, block: &[u8]) -> SingleExchangeOutcome {
            self.blocks.push(block.to_vec());
            let mut reply = Vec::new();
            match block[INS_INDEX] {
                INS_SELECT => reply.extend_from_slice(&SW_SUCCESS),
                INS_READ_BINARY => {
                    let offset =
                        (usize::from(block[P1_INDEX]) << u8::BITS) | usize::from(block[P2_INDEX]);
                    let end = (offset + LE_MAX_READ).min(self.file.len());
                    reply.extend_from_slice(self.file.get(offset..end).unwrap_or_default());
                    reply.extend_from_slice(&SW_SUCCESS);
                }
                INS_MSE
                    if block
                        .windows(MSE_NAMES_CAN.len())
                        .any(|w| w == MSE_NAMES_CAN) =>
                {
                    reply.extend_from_slice(&self.can_status);
                }
                INS_MSE
                    if block
                        .windows(MSE_NAMES_ORG_PIN1.len())
                        .any(|w| w == MSE_NAMES_ORG_PIN1)
                        || block
                            .windows(MSE_NAMES_ORG_PUK.len())
                            .any(|w| w == MSE_NAMES_ORG_PUK) =>
                {
                    reply.extend_from_slice(&self.org_pin1_status);
                }
                _ => reply.extend_from_slice(&SW_REFERENCE_NOT_FOUND),
            }
            SingleExchangeOutcome::Response(reply)
        }

        fn exchange_credential(&mut self, block: &[u8]) -> SingleExchangeOutcome {
            self.blocks.push(block.to_vec());
            SingleExchangeOutcome::NoCard
        }
    }

    fn card_access_exchange(domain: refineid_pace::PaceDomain) -> CardAccessExchange {
        card_access_exchange_with_statuses(domain, SW_REFERENCE_NOT_FOUND, SW_SUCCESS)
    }

    fn card_access_exchange_with_statuses(
        domain: refineid_pace::PaceDomain,
        can_status: [u8; 2],
        org_pin1_status: [u8; 2],
    ) -> CardAccessExchange {
        let mut fields = refineid_ber::BerEncoder::default();
        fields
            .push_tlv(TAG_OID, ID_PACE_GM_256)
            .expect("the OID encodes");
        fields
            .push_tlv(TAG_INTEGER, [PACE_VERSION])
            .expect("the version encodes");
        fields
            .push_tlv(TAG_INTEGER, [domain.parameter_id()])
            .expect("the parameter encodes");
        let info = refineid_ber::tlv(TAG_SEQUENCE, fields.finish()).expect("PACEInfo encodes");
        CardAccessExchange {
            file: refineid_ber::tlv(TAG_SET, info).expect("the SET encodes"),
            can_status,
            org_pin1_status,
            blocks: Vec::new(),
        }
    }

    fn sent_mse(exchange: &CardAccessExchange) -> Vec<&Vec<u8>> {
        exchange
            .blocks
            .iter()
            .filter(|block| block[INS_INDEX] == INS_MSE)
            .collect()
    }

    fn sent_general_authenticate(exchange: &CardAccessExchange) -> Vec<&Vec<u8>> {
        exchange
            .blocks
            .iter()
            .filter(|block| block[INS_INDEX] == INS_GENERAL_AUTHENTICATE)
            .collect()
    }

    #[test]
    fn a_can_handshake_never_starts_against_an_organization_card() {
        for domain in [
            refineid_pace::PaceDomain::NistP384,
            refineid_pace::PaceDomain::NistP256,
        ] {
            let (outcome, exchange) = contactless_connect(
                AndroidCardTransport::new(card_access_exchange(domain), CardExchangeLevel::Apdu),
                SYNTHETIC_CAN_DIGITS.to_vec(),
            );
            assert!(matches!(
                outcome,
                ContactlessOpenOutcome::Failure(CertificateReadFailure::OrganizationCard)
            ));
            assert!(
                sent_general_authenticate(&exchange).is_empty(),
                "no PACE GENERAL AUTHENTICATE starts against an organization card"
            );
        }
    }

    #[test]
    fn an_estonian_nist_card_accepting_can_starts_can_pace() {
        for domain in [
            refineid_pace::PaceDomain::NistP384,
            refineid_pace::PaceDomain::NistP256,
        ] {
            let exchange =
                card_access_exchange_with_statuses(domain, SW_SUCCESS, SW_REFERENCE_NOT_FOUND);
            let (outcome, exchange) = contactless_connect(
                AndroidCardTransport::new(exchange, CardExchangeLevel::Apdu),
                SYNTHETIC_CAN_DIGITS.to_vec(),
            );
            assert!(matches!(
                outcome,
                ContactlessOpenOutcome::Failure(CertificateReadFailure::PaceRejected)
            ));
            assert!(
                !sent_general_authenticate(&exchange).is_empty(),
                "NIST personal card proceeds to CAN PACE handshake"
            );
        }
    }

    #[test]
    fn a_can_goes_to_a_citizen_card_under_the_can_reference_only() {
        let (outcome, exchange) = contactless_connect(
            AndroidCardTransport::new(
                card_access_exchange(refineid_pace::PaceDomain::BrainpoolP384r1),
                CardExchangeLevel::Apdu,
            ),
            SYNTHETIC_CAN_DIGITS.to_vec(),
        );
        assert!(matches!(
            outcome,
            ContactlessOpenOutcome::Failure(CertificateReadFailure::PaceRejected)
        ));
        let mse = sent_mse(&exchange);
        assert_eq!(mse.len(), 1);
        assert!(
            mse[0]
                .windows(MSE_NAMES_CAN.len())
                .any(|window| window == MSE_NAMES_CAN),
            "MSE:Set AT names the CAN reference"
        );
    }

    #[test]
    fn a_card_naming_no_kind_starts_no_pace_handshake() {
        let mut exchange = card_access_exchange(refineid_pace::PaceDomain::NistP384);
        let info = exchange.file.clone();
        let mixed: Vec<u8> = [
            info.get(2..).expect("the SET has a header"),
            card_access_exchange(refineid_pace::PaceDomain::BrainpoolP384r1)
                .file
                .get(2..)
                .expect("the SET has a header"),
        ]
        .concat();
        exchange.file = refineid_ber::tlv(TAG_SET, mixed).expect("the SET encodes");
        let (outcome, exchange) = contactless_connect(
            AndroidCardTransport::new(exchange, CardExchangeLevel::Apdu),
            SYNTHETIC_CAN_DIGITS.to_vec(),
        );
        assert!(matches!(
            outcome,
            ContactlessOpenOutcome::Failure(CertificateReadFailure::Rejected)
        ));
        assert!(sent_general_authenticate(&exchange).is_empty());
    }

    #[test]
    fn read_on_card_ca_certificates_restores_pkcs15_when_ca_files_are_absent() {
        use refineid_pkcs15::PKCS15_AID;

        use super::{
            read_on_card_ca_certificates, set_last_read_intermediate_ca, set_last_read_root_ca,
        };

        /// MF file identifier (`3F00`, ISO/IEC 7816-4 section 7.1.1).
        const MF_FID: [u8; 2] = [0x3F, 0x00];

        struct AbsentCaExchange {
            commands: Vec<Vec<u8>>,
            not_found_count: usize,
        }

        impl SingleBlockExchange for AbsentCaExchange {
            fn exchange_public(&mut self, block: &[u8]) -> SingleExchangeOutcome {
                self.commands.push(block.to_vec());
                let selects_pkcs15 = block.get(INS_INDEX) == Some(&INS_SELECT)
                    && block.windows(PKCS15_AID.len()).any(|w| w == PKCS15_AID);
                let selects_mf = block.get(INS_INDEX) == Some(&INS_SELECT)
                    && block.windows(MF_FID.len()).any(|w| w == MF_FID);
                let reply = if selects_pkcs15 || selects_mf {
                    SW_SUCCESS.to_vec()
                } else {
                    self.not_found_count += 1;
                    SW_FILE_NOT_FOUND.to_vec()
                };
                SingleExchangeOutcome::Response(reply)
            }

            fn exchange_credential(&mut self, _block: &[u8]) -> SingleExchangeOutcome {
                SingleExchangeOutcome::NoCard
            }
        }

        set_last_read_root_ca(None);
        set_last_read_intermediate_ca(None);
        let mut transport = AndroidCardTransport::new(
            AbsentCaExchange {
                commands: Vec::new(),
                not_found_count: 0,
            },
            CardExchangeLevel::Apdu,
        );
        read_on_card_ca_certificates(&mut transport)
            .expect("PKCS#15 re-select succeeds when CA files are absent");
        let exchange = transport.into_exchange();
        assert!(
            exchange.not_found_count >= 2,
            "both absent FINEID CA files must be answered with 6A82"
        );
        let last = exchange.commands.last().expect("at least one command sent");
        assert!(
            last.windows(PKCS15_AID.len()).any(|w| w == PKCS15_AID),
            "PKCS#15 application must be re-selected even when on-card CA files are absent"
        );
    }

    #[test]
    fn read_on_card_ca_certificates_propagates_pkcs15_restore_failure() {
        use super::{
            read_on_card_ca_certificates, set_last_read_intermediate_ca, set_last_read_root_ca,
        };

        const MF_FID: [u8; 2] = [0x3F, 0x00];

        struct FailingRestoreExchange;

        impl SingleBlockExchange for FailingRestoreExchange {
            fn exchange_public(&mut self, block: &[u8]) -> SingleExchangeOutcome {
                let selects_mf = block.get(INS_INDEX) == Some(&INS_SELECT)
                    && block.windows(MF_FID.len()).any(|w| w == MF_FID);
                let reply = if selects_mf {
                    SW_SUCCESS.to_vec()
                } else {
                    SW_FILE_NOT_FOUND.to_vec()
                };
                SingleExchangeOutcome::Response(reply)
            }

            fn exchange_credential(&mut self, _block: &[u8]) -> SingleExchangeOutcome {
                SingleExchangeOutcome::NoCard
            }
        }

        set_last_read_root_ca(None);
        set_last_read_intermediate_ca(None);
        let mut transport =
            AndroidCardTransport::new(FailingRestoreExchange, CardExchangeLevel::Apdu);
        assert_eq!(
            read_on_card_ca_certificates(&mut transport),
            Err(CertificateReadFailure::Rejected)
        );
    }

    #[test]
    fn read_on_card_ca_certificates_stops_immediately_on_transport_timeout() {
        use refineid_pkcs15::PKCS15_AID;

        use super::{
            read_on_card_ca_certificates, set_last_read_intermediate_ca, set_last_read_root_ca,
        };

        const MF_FID: [u8; 2] = [0x3F, 0x00];
        const EF_ISSUING_CA_FID: [u8; 2] = [0x43, 0x36];

        struct TimeoutOnIssuingCaExchange {
            commands: Vec<Vec<u8>>,
        }

        impl SingleBlockExchange for TimeoutOnIssuingCaExchange {
            fn exchange_public(&mut self, block: &[u8]) -> SingleExchangeOutcome {
                self.commands.push(block.to_vec());
                if block.get(INS_INDEX) == Some(&INS_SELECT)
                    && block
                        .windows(EF_ISSUING_CA_FID.len())
                        .any(|w| w == EF_ISSUING_CA_FID)
                {
                    return SingleExchangeOutcome::TimeoutUnknownState;
                }
                let selects_mf = block.get(INS_INDEX) == Some(&INS_SELECT)
                    && block.windows(MF_FID.len()).any(|w| w == MF_FID);
                let reply = if selects_mf {
                    SW_SUCCESS.to_vec()
                } else {
                    SW_FILE_NOT_FOUND.to_vec()
                };
                SingleExchangeOutcome::Response(reply)
            }

            fn exchange_credential(&mut self, _block: &[u8]) -> SingleExchangeOutcome {
                SingleExchangeOutcome::NoCard
            }
        }

        set_last_read_root_ca(None);
        set_last_read_intermediate_ca(None);
        let mut transport = AndroidCardTransport::new(
            TimeoutOnIssuingCaExchange {
                commands: Vec::new(),
            },
            CardExchangeLevel::Apdu,
        );
        assert_eq!(
            read_on_card_ca_certificates(&mut transport),
            Err(CertificateReadFailure::Transport)
        );
        let exchange = transport.into_exchange();
        assert!(
            exchange
                .commands
                .iter()
                .all(|cmd| !cmd.windows(PKCS15_AID.len()).any(|w| w == PKCS15_AID)),
            "no PKCS#15 SELECT should follow an uncertain timeout"
        );
    }

    /// Synthetic ASCII stand-ins for the qualified-signature inputs.
    const SYNTHETIC_PIN2: &[u8] = b"135790";
    const SYNTHETIC_MESSAGE: &[u8] = b"synthetic message";
    const SYNTHETIC_CERTIFICATE: &[u8] = b"synthetic certificate";

    #[test]
    fn authentication_sign_through_contactless_channel_preserves_failure_mappings() {
        const SYNTHETIC_AUTH_PIN: &[u8] = b"aaaa";
        contactless_close();

        let (missing_session, exchange) = contactless_authenticate_and_sign(
            transport(),
            ContactlessChannel::HeldSession,
            AuthenticationSigningAlgorithm::EcdsaP384Sha256,
            SYNTHETIC_AUTH_PIN.to_vec(),
            AuthenticationSigningInput::Message(SYNTHETIC_MESSAGE),
        );
        assert_eq!(
            missing_session.err(),
            Some(AuthenticationSignFailure::CardUnavailable)
        );
        assert_eq!(exchange.blocks, 0);

        let (invalid_can, exchange) = contactless_authenticate_and_sign(
            transport(),
            ContactlessChannel::Pace(NON_DIGIT_CAN.to_vec()),
            AuthenticationSigningAlgorithm::EcdsaP384Sha256,
            SYNTHETIC_AUTH_PIN.to_vec(),
            AuthenticationSigningInput::Message(SYNTHETIC_MESSAGE),
        );
        assert_eq!(invalid_can.err(), Some(AuthenticationSignFailure::Bridge));
        assert_eq!(exchange.blocks, 0);

        let (pace_rejected, exchange) = contactless_authenticate_and_sign(
            AndroidCardTransport::new(
                card_access_exchange(refineid_pace::PaceDomain::BrainpoolP384r1),
                CardExchangeLevel::Apdu,
            ),
            ContactlessChannel::Pace(SYNTHETIC_CAN_DIGITS.to_vec()),
            AuthenticationSigningAlgorithm::EcdsaP384Sha256,
            SYNTHETIC_AUTH_PIN.to_vec(),
            AuthenticationSigningInput::Message(SYNTHETIC_MESSAGE),
        );
        assert_eq!(
            pace_rejected.err(),
            Some(AuthenticationSignFailure::PaceRejected)
        );
        assert_eq!(sent_mse(&exchange).len(), 1);

        let (organization_card, exchange) = contactless_authenticate_and_sign(
            AndroidCardTransport::new(
                card_access_exchange(refineid_pace::PaceDomain::NistP384),
                CardExchangeLevel::Apdu,
            ),
            ContactlessChannel::Pace(SYNTHETIC_CAN_DIGITS.to_vec()),
            AuthenticationSigningAlgorithm::EcdsaP384Sha256,
            SYNTHETIC_AUTH_PIN.to_vec(),
            AuthenticationSigningInput::Message(SYNTHETIC_MESSAGE),
        );
        assert_eq!(
            organization_card.err(),
            Some(AuthenticationSignFailure::Transport)
        );
        assert!(sent_general_authenticate(&exchange).is_empty());

        assert_eq!(
            sign_channel_failure(SecureChannelFailure::CardUnavailable),
            AuthenticationSignFailure::CardUnavailable
        );
        assert_eq!(
            sign_channel_failure(SecureChannelFailure::PaceRejected),
            AuthenticationSignFailure::PaceRejected
        );
        assert_eq!(
            sign_channel_failure(SecureChannelFailure::UnknownCard),
            AuthenticationSignFailure::Transport
        );
        assert_eq!(
            sign_selection_failure::<&str>(Pkcs15Error::Outcome(TransportOutcome::NoCard)),
            AuthenticationSignFailure::CardUnavailable
        );
        assert_eq!(
            sign_selection_failure::<&str>(Pkcs15Error::Empty),
            AuthenticationSignFailure::Transport
        );
    }

    #[test]
    fn qualified_operations_without_a_held_session_send_nothing() {
        contactless_close();

        let (certificate, exchange) =
            contactless_read_qualified_certificate(transport(), ContactlessChannel::HeldSession);
        assert!(matches!(
            certificate,
            Err(CertificateReadFailure::CardUnavailable)
        ));
        assert_eq!(exchange.blocks, 0);

        let (pin2, exchange) = contactless_probe_pin2(transport(), ContactlessChannel::HeldSession);
        assert!(matches!(pin2, Err(PinPreflightFailure::CardUnavailable)));
        assert_eq!(exchange.blocks, 0);

        let (signature, exchange) = contactless_qualified_sign(
            transport(),
            ContactlessChannel::HeldSession,
            QualifiedSigningAlgorithm::EcdsaP384Sha384,
            SYNTHETIC_PIN2.to_vec(),
            QualifiedSigningInput::Message(SYNTHETIC_MESSAGE),
            SYNTHETIC_CERTIFICATE,
        );
        assert!(matches!(
            signature,
            Err(QualifiedSignFailure::CardUnavailable)
        ));
        assert_eq!(exchange.blocks, 0);
    }

    #[test]
    fn accepts_only_six_digit_can_shapes() {
        assert!(reconstruct_can(SYNTHETIC_CAN_DIGITS.to_vec()).is_some());
        assert!(reconstruct_can(NON_DIGIT_CAN.to_vec()).is_none());
        assert!(reconstruct_can(SHORT_CAN.to_vec()).is_none());
        assert!(reconstruct_can(Vec::new()).is_none());
    }

    #[test]
    fn maps_pace_errors_onto_channel_failures() {
        assert_eq!(
            map_pace_error::<&str>(&PaceError::Outcome(TransportOutcome::NoCard)),
            SecureChannelFailure::CardUnavailable
        );
        assert_eq!(
            map_pace_error::<&str>(&PaceError::AuthMismatch),
            SecureChannelFailure::PaceRejected
        );
        assert_eq!(
            map_pace_error::<&str>(&PaceError::Status(
                "mutual-auth",
                StatusWord::AuthenticationFailed,
            )),
            SecureChannelFailure::PaceRejected
        );
        assert_eq!(
            map_pace_error(&PaceError::Transport("backend")),
            SecureChannelFailure::Transport
        );
        assert_eq!(
            map_pace_error::<&str>(&PaceError::Outcome(TransportOutcome::ProtocolDesync)),
            SecureChannelFailure::Transport
        );
        assert_eq!(
            map_pace_error::<&str>(&PaceError::ReflectedKey),
            SecureChannelFailure::Transport
        );
        assert_eq!(
            map_pace_error::<&str>(&PaceError::Encoding),
            SecureChannelFailure::Bridge
        );
        assert_eq!(
            map_pace_error::<&str>(&PaceError::NoSupportedSuite),
            SecureChannelFailure::Transport
        );
        assert_eq!(
            map_pace_error::<&str>(&PaceError::PasswordDeactivated),
            SecureChannelFailure::Bridge
        );
    }

    #[test]
    fn maps_card_access_read_errors_onto_channel_failures() {
        assert_eq!(
            map_pace_error::<&str>(&PaceError::CardAccessRead(Pkcs15Error::Outcome(
                TransportOutcome::ReaderRemoved
            ))),
            SecureChannelFailure::CardUnavailable
        );
        assert_eq!(
            map_pace_error::<&str>(&PaceError::CardAccessRead(Pkcs15Error::Status(
                StatusWord::FileNotFound
            ))),
            SecureChannelFailure::Transport
        );
        assert_eq!(
            map_pace_error(&PaceError::CardAccessRead(Pkcs15Error::Transport(
                "backend"
            ))),
            SecureChannelFailure::Transport
        );
        assert_eq!(
            map_pace_error::<&str>(&PaceError::CardAccessRead(Pkcs15Error::Empty)),
            SecureChannelFailure::Transport
        );
    }

    #[test]
    fn folds_preflight_failures_onto_the_open_vocabulary() {
        assert_eq!(
            open_preflight_failure(PinPreflightFailure::CardUnavailable),
            CertificateReadFailure::CardUnavailable
        );
        assert_eq!(
            open_preflight_failure(PinPreflightFailure::Transport),
            CertificateReadFailure::Transport
        );
        assert_eq!(
            open_preflight_failure(PinPreflightFailure::Bridge),
            CertificateReadFailure::Bridge
        );
    }

    // The session CAN was proven at connect, so a later PACE refusal on
    // the qualified path is a transport anomaly, never a CAN outcome: the
    // PIN2 and qualified-sign vocabularies carry no PACE-rejected code.
    #[test]
    fn folds_channel_failures_onto_the_pin2_vocabulary() {
        assert_eq!(
            pin2_channel_failure(SecureChannelFailure::CardUnavailable),
            PinPreflightFailure::CardUnavailable
        );
        assert_eq!(
            pin2_channel_failure(SecureChannelFailure::PaceRejected),
            PinPreflightFailure::Transport
        );
        assert_eq!(
            pin2_channel_failure(SecureChannelFailure::Transport),
            PinPreflightFailure::Transport
        );
        assert_eq!(
            pin2_channel_failure(SecureChannelFailure::Bridge),
            PinPreflightFailure::Bridge
        );
    }

    #[test]
    fn folds_channel_failures_onto_the_qualified_vocabulary() {
        assert_eq!(
            qualified_channel_failure(SecureChannelFailure::CardUnavailable),
            QualifiedSignFailure::CardUnavailable
        );
        assert_eq!(
            qualified_channel_failure(SecureChannelFailure::PaceRejected),
            QualifiedSignFailure::Transport
        );
        assert_eq!(
            qualified_channel_failure(SecureChannelFailure::Transport),
            QualifiedSignFailure::Transport
        );
        assert_eq!(
            qualified_channel_failure(SecureChannelFailure::Bridge),
            QualifiedSignFailure::Bridge
        );
    }
}
