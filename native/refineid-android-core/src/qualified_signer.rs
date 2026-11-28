// Copyright 2026 Petri Koistinen
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! One-shot PIN2 verification and qualified-key SHA-384 signing.
//!
//! The counter-safe preflight runs first. The public qualified certificate is
//! then read in the same exclusive operation, which proves the requested key
//! profile. Only after exact certificate matching is one fresh PIN2 handed to
//! the core's qualified-key unlock, which on an organization card makes
//! DF.ESIGN current before it sends PIN2 through the non-replayable credential
//! path; the key it returns signs once with one MSE/PSO chain.
//!
//! The retry rule is core's, for every credential: refused at one try
//! left or an unreadable counter, sent otherwise. At no tries left or blocked
//! the VERIFY goes out and the card's own answer reaches the holder. The
//! preflight refuses before the certificate read; the unlock then reads the
//! counter in the directory PIN2 lives in and floors on that reading itself.

use refineid_apdu::{CardTransport, TransportOutcome};
use refineid_auth::{
    AuthError, Pin2, PinReferenceScheme, PinSlot, UnvalidatedSecret, VerifyOutcome,
};
use refineid_digest::Sha384;
use refineid_pkcs15::{Pkcs15Error, Pkcs15Ops};
use refineid_sign::{QualifiedUnlockError, SignError, SignOps, SignScheme, SigningKey};

use crate::card_certificate::{
    CardCertificate, CardKeyProfile, CertificateReadFailure, DiscoveredQualifiedCert,
    read_qualified_certificate_contact, read_qualified_certificate_with_discovery,
};
use crate::card_transport::{AndroidCardTransport, SingleBlockExchange};
use crate::pin_status::{PinPreflightFailure, PinState, map_auth_error, probe_pin_preflight};

/// Upper bound for the exact CMS signed-attribute bytes hashed here.
pub(crate) const MAXIMUM_QUALIFIED_SIGNING_CONTENT_LENGTH: usize = 1_024 * 1_024;

/// Qualified-document algorithms supported by the reviewed public core.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum QualifiedSigningAlgorithm {
    /// RSASSA-PKCS1-v1_5 with SHA-384 and an RSA-3072 qualified key.
    RsaPkcs1Sha384,
    /// ECDSA with SHA-384 and a P-384 qualified key.
    EcdsaP384Sha384,
}

/// Whether this boundary hashes a content message or accepts a caller-asserted digest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum QualifiedSigningInput<'a> {
    /// Hash these complete message bytes with SHA-384.
    Message(&'a [u8]),
    /// Use these bytes as an already-computed SHA-384 digest after exact-length validation.
    Prehashed(&'a [u8]),
}

impl QualifiedSigningAlgorithm {
    pub(crate) const fn accepts_profile(self, profile: CardKeyProfile) -> bool {
        matches!(
            (self, profile),
            (Self::RsaPkcs1Sha384, CardKeyProfile::Rsa3072)
                | (Self::EcdsaP384Sha384, CardKeyProfile::EcdsaP384)
        )
    }
}

/// Locally shaped qualified signature returned by the card.
pub(crate) struct QualifiedSignature {
    /// Algorithm that produced the bytes.
    pub(crate) algorithm: QualifiedSigningAlgorithm,
    /// RSA modulus-wide bytes or raw ECDSA `r || s`.
    pub(crate) bytes: Vec<u8>,
}

impl core::fmt::Debug for QualifiedSignature {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("QualifiedSignature")
            .field("algorithm", &self.algorithm)
            .field("length", &self.bytes.len())
            .finish()
    }
}

impl Drop for QualifiedSignature {
    fn drop(&mut self) {
        self.bytes.fill(0);
    }
}

/// Coarse one-shot failures safe to encode across JNI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum QualifiedSignFailure {
    /// The submitted PIN2 did not satisfy its local digit predicate.
    InvalidPin,
    /// The retry floor refused: one try left, or an unreadable counter.
    SafetyRefused,
    /// EstEID 2025 Signature PIN 2 is still at its initial factory value and
    /// must be changed before document signing is permitted.
    Pin2ChangeRequired,
    /// The card answered that PIN2 is blocked, invalidated, or became exhausted on this attempt.
    PinLocked,
    /// The card rejected the submitted PIN2 without exhausting it.
    WrongPin {
        /// Attempts the card reports remaining, at least one.
        retries_left: u8,
    },
    /// VERIFY returned a status outside the reviewed outcome vocabulary.
    VerificationRejected,
    /// EF.4332 could not be selected or read.
    CertificateRejected,
    /// EF.4332 was not a valid supported public certificate.
    InvalidCertificate,
    /// The card certificate no longer matches the certificate the caller used.
    CertificateMismatch,
    /// The requested algorithm does not match the card certificate profile.
    KeyProfileMismatch,
    /// The card rejected or malformed the signing chain.
    SigningRejected,
    /// Card or reader disappeared from the slot.
    CardUnavailable,
    /// Transport state became unusable or indeterminate.
    Transport,
    /// An impossible local shape reached the bridge.
    Bridge,
}

/// Public-certificate read seam retained inside the exclusive sign operation.
pub(crate) trait QualifiedCertificateSource: CardTransport {
    fn read_qualified_certificate_for_signing(
        &mut self,
    ) -> Result<CardCertificate, CertificateReadFailure>;

    fn read_qualified_certificate_for_signing_with_discovery(
        &mut self,
    ) -> Result<DiscoveredQualifiedCert, CertificateReadFailure> {
        self.read_qualified_certificate_for_signing()
            .map(|certificate| DiscoveredQualifiedCert {
                certificate,
                key_reference: None,
                application_aid: None,
            })
    }
}

impl<Exchange> QualifiedCertificateSource for AndroidCardTransport<Exchange>
where
    Exchange: SingleBlockExchange,
{
    fn read_qualified_certificate_for_signing(
        &mut self,
    ) -> Result<CardCertificate, CertificateReadFailure> {
        read_qualified_certificate_contact(self)
    }

    fn read_qualified_certificate_for_signing_with_discovery(
        &mut self,
    ) -> Result<DiscoveredQualifiedCert, CertificateReadFailure> {
        read_qualified_certificate_with_discovery(self, true)
    }
}

/// Present one fresh PIN2 exactly once and sign one signed-attribute value.
pub(crate) fn qualified_sign<T>(
    transport: &mut T,
    algorithm: QualifiedSigningAlgorithm,
    pin_bytes: Vec<u8>,
    input: QualifiedSigningInput<'_>,
    expected_certificate: &[u8],
) -> Result<QualifiedSignature, QualifiedSignFailure>
where
    T: QualifiedCertificateSource,
{
    let digest = prepared_qualified_digest(input)?;
    let pin_input = UnvalidatedSecret::from_owned_bytes(pin_bytes);
    let pin = Pin2::reconstruct(pin_input).map_err(|_| QualifiedSignFailure::InvalidPin)?;
    let preflight = probe_pin_preflight(transport, PinSlot::Pin2).map_err(map_preflight_failure)?;
    let defer_pin2_floor_to_alternate_aid = preflight.scheme == PinReferenceScheme::Estonian
        && matches!(
            preflight.state,
            PinState::NoInformation | PinState::Unrecognised
        );
    if !preflight.retry_floor_permits && !defer_pin2_floor_to_alternate_aid {
        return Err(QualifiedSignFailure::SafetyRefused);
    }

    let discovered = transport
        .read_qualified_certificate_for_signing_with_discovery()
        .map_err(map_certificate_failure)?;
    if !preflight.retry_floor_permits && discovered.application_aid.is_none() {
        return Err(QualifiedSignFailure::SafetyRefused);
    }
    if discovered.certificate.der().as_bytes() != expected_certificate {
        return Err(QualifiedSignFailure::CertificateMismatch);
    }
    if !algorithm.accepts_profile(discovered.certificate.profile()) {
        return Err(QualifiedSignFailure::KeyProfileMismatch);
    }

    let scheme = SignScheme::from(preflight.scheme);
    let mut selected_custom_aid = false;
    let key = if preflight.scheme == PinReferenceScheme::Estonian {
        if let Some(aid) = discovered.application_aid.as_ref() {
            if let Err(error) = transport.select_application(aid) {
                let _ = transport.select_pkcs15_application();
                return Err(map_directory_error(error));
            }
            selected_custom_aid = true;
        }
        let unlock_result = match discovered.key_reference {
            Some(key_reference) => {
                transport.unlock_qualified_key_with_reference(scheme, key_reference, pin)
            }
            None => transport.unlock_qualified_key(scheme, pin),
        };
        match unlock_result {
            Ok(key) => key,
            Err(error) => {
                if selected_custom_aid {
                    let _ = transport.select_pkcs15_application();
                }
                return Err(map_unlock_error(error));
            }
        }
    } else {
        transport
            .unlock_qualified_key(scheme, pin)
            .map_err(map_unlock_error)?
    };
    let result = sign_with_qualified_key(key, algorithm, digest);
    if selected_custom_aid {
        let _ = transport.select_pkcs15_application();
    }
    result
}

/// The SHA-384 digest a qualified signature signs: the hash of bounded
/// content, or a caller's digest of the exact length.
pub(crate) fn prepared_qualified_digest(
    input: QualifiedSigningInput<'_>,
) -> Result<Sha384, QualifiedSignFailure> {
    match input {
        QualifiedSigningInput::Message(content) => {
            if content.len() > MAXIMUM_QUALIFIED_SIGNING_CONTENT_LENGTH {
                return Err(QualifiedSignFailure::Bridge);
            }
            Ok(Sha384::of(content))
        }
        QualifiedSigningInput::Prehashed(digest_bytes) => digest_bytes
            .try_into()
            .map(Sha384::from_bytes)
            .map_err(|_| QualifiedSignFailure::Bridge),
    }
}

/// One signature by a qualified key already made ready to sign.
pub(crate) fn sign_with_qualified_key<T: CardTransport>(
    key: SigningKey<'_, T>,
    algorithm: QualifiedSigningAlgorithm,
    digest: Sha384,
) -> Result<QualifiedSignature, QualifiedSignFailure> {
    let bytes = match algorithm {
        QualifiedSigningAlgorithm::RsaPkcs1Sha384 => key
            .sign_prehashed_sha384_rsa(digest.into_bytes())
            .map(|signature| signature.into_bytes()),
        QualifiedSigningAlgorithm::EcdsaP384Sha384 => key
            .sign_prehashed_sha384_ecdsa(digest.into_bytes())
            .map(|signature| signature.into_bytes()),
    }
    .map_err(map_sign_error)?;
    Ok(QualifiedSignature { algorithm, bytes })
}

fn map_unlock_error<E>(error: QualifiedUnlockError<E>) -> QualifiedSignFailure {
    match error {
        QualifiedUnlockError::PinRefused(VerifyOutcome::WrongPin { retries_left })
            if retries_left.is_exhausted() =>
        {
            QualifiedSignFailure::PinLocked
        }
        QualifiedUnlockError::PinRefused(VerifyOutcome::WrongPin { retries_left }) => {
            QualifiedSignFailure::WrongPin {
                retries_left: retries_left.get(),
            }
        }
        QualifiedUnlockError::PinRefused(VerifyOutcome::Locked) => QualifiedSignFailure::PinLocked,
        QualifiedUnlockError::PinRefused(VerifyOutcome::Other(_)) => {
            QualifiedSignFailure::VerificationRejected
        }
        // The core never reports an accepted PIN as a refusal.
        QualifiedUnlockError::PinRefused(VerifyOutcome::Ok) => QualifiedSignFailure::Bridge,
        QualifiedUnlockError::Verify(AuthError::RetryFloor(_)) => {
            QualifiedSignFailure::SafetyRefused
        }
        QualifiedUnlockError::Pin2ChangeRequired
        | QualifiedUnlockError::Verify(AuthError::Pin2ChangeRequired) => {
            QualifiedSignFailure::Pin2ChangeRequired
        }
        QualifiedUnlockError::Verify(error) => map_preflight_failure(map_auth_error(error)),
        QualifiedUnlockError::Directory(error) => map_directory_error(error),
        QualifiedUnlockError::UnsupportedScheme(_) => QualifiedSignFailure::SigningRejected,
    }
}

/// DF.ESIGN would not become current, so PIN2 was never sent.
pub(crate) fn map_directory_error<E>(error: Pkcs15Error<E>) -> QualifiedSignFailure {
    match error {
        Pkcs15Error::Outcome(TransportOutcome::NoCard | TransportOutcome::ReaderRemoved) => {
            QualifiedSignFailure::CardUnavailable
        }
        Pkcs15Error::Transport(_)
        | Pkcs15Error::Outcome(
            TransportOutcome::TimeoutUnknownState
            | TransportOutcome::CardReset
            | TransportOutcome::ProtocolDesync,
        ) => QualifiedSignFailure::Transport,
        Pkcs15Error::Status(_) => QualifiedSignFailure::SigningRejected,
        Pkcs15Error::Outcome(TransportOutcome::Response(_))
        | Pkcs15Error::Aid(_)
        | Pkcs15Error::Command(_)
        | Pkcs15Error::Empty
        | Pkcs15Error::TooLarge
        | Pkcs15Error::InvalidData(_) => QualifiedSignFailure::Bridge,
    }
}

const fn map_preflight_failure(failure: PinPreflightFailure) -> QualifiedSignFailure {
    match failure {
        PinPreflightFailure::CardUnavailable => QualifiedSignFailure::CardUnavailable,
        PinPreflightFailure::Transport => QualifiedSignFailure::Transport,
        PinPreflightFailure::Bridge => QualifiedSignFailure::Bridge,
    }
}

pub(crate) const fn map_certificate_failure(
    failure: CertificateReadFailure,
) -> QualifiedSignFailure {
    match failure {
        CertificateReadFailure::CardUnavailable => QualifiedSignFailure::CardUnavailable,
        CertificateReadFailure::Rejected => QualifiedSignFailure::CertificateRejected,
        CertificateReadFailure::Transport => QualifiedSignFailure::Transport,
        CertificateReadFailure::InvalidCertificate => QualifiedSignFailure::InvalidCertificate,
        // The qualified path never opens a PACE channel; a channel
        // refusal reaching it is a local impossibility.
        CertificateReadFailure::PaceRejected
        | CertificateReadFailure::Bridge
        | CertificateReadFailure::ActivationRequired
        | CertificateReadFailure::OrganizationCard => QualifiedSignFailure::Bridge,
    }
}

fn map_sign_error<E>(error: SignError<E>) -> QualifiedSignFailure {
    match error {
        SignError::Outcome(TransportOutcome::NoCard | TransportOutcome::ReaderRemoved) => {
            QualifiedSignFailure::CardUnavailable
        }
        SignError::Transport(_)
        | SignError::Outcome(
            TransportOutcome::TimeoutUnknownState
            | TransportOutcome::CardReset
            | TransportOutcome::ProtocolDesync,
        ) => QualifiedSignFailure::Transport,
        SignError::Status(_, _)
        | SignError::UnexpectedSignatureLength { .. }
        | SignError::UnsupportedKey { .. } => QualifiedSignFailure::SigningRejected,
        SignError::Outcome(TransportOutcome::Response(_)) | SignError::Command(_) => {
            QualifiedSignFailure::Bridge
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;

    use refineid_apdu::iso7816::SelectFile;
    use refineid_apdu::{
        CardTransport, CommandApdu, CredentialCommand, PinRetries, ResponseApdu, StatusWord,
        TransportOutcome,
    };
    use refineid_auth::verify::VERIFY_INS;
    use refineid_auth::{PinReferenceScheme, PinSlot};
    use refineid_digest::Sha384;
    use refineid_sign::commands::{MSE_INS, PSO_INS};
    use refineid_sign::{ECDSA_P384_SIG_BYTES, RSA_3072_SIG_BYTES};

    use super::{
        MAXIMUM_QUALIFIED_SIGNING_CONTENT_LENGTH, QualifiedCertificateSource, QualifiedSignFailure,
        QualifiedSigningAlgorithm, QualifiedSigningInput, qualified_sign,
    };
    use crate::card_certificate::{
        CardCertificate, CardKeyProfile, CertificateDer, CertificateReadFailure,
    };

    const SAFE_RETRIES: u8 = 2;
    const LOW_RETRIES: u8 = 1;
    const NO_RETRIES: u8 = 0;
    const PUBLIC_PREFLIGHT_CALLS: usize = 2;
    /// The preflight's two probes and the probe of the VERIFY primitive's floor.
    const PUBLIC_CALLS_BEFORE_PIN2: usize = 3;
    /// Those three probes, MSE:SET, PSO:HASH and PSO:CDS.
    const FULL_RSA_PUBLIC_CALLS: usize = 6;
    const PSO_HASH_PUBLIC_COMMAND_INDEX: usize = 4;
    /// The preflight's three probes, SELECT MF, SELECT DF.ESIGN and the floor's
    /// PIN2 probe inside DF.ESIGN precede the PIN2.
    const ORGANIZATION_PIN2_AFTER_PUBLIC_CALLS: usize = 6;
    const VERIFY_INSTRUCTION: u8 = 0x20;
    const INSTRUCTION_OFFSET: usize = 1;
    const REFERENCE_OFFSET: usize = 3;
    const SYNTHETIC_PIN2: &[u8] = b"135790";
    const SYNTHETIC_CONTENT: &[u8] = b"qualified signed attributes";
    const SYNTHETIC_CERTIFICATE: &[u8] = b"typed synthetic certificate";
    const DIFFERENT_CERTIFICATE: &[u8] = b"different synthetic certificate";
    const SIGNATURE_FILL: u8 = 0xA5;
    const SINGLE_EXCESS_BYTE_COUNT: usize = 1;

    struct ScriptedTransport {
        public_responses: VecDeque<TransportOutcome>,
        public_commands: Vec<Vec<u8>>,
        credential_response: TransportOutcome,
        public_calls: usize,
        credential_calls: usize,
        /// Public commands already sent, and the P2 reference, at each
        /// credential command.
        credentials: Vec<(usize, Option<u8>)>,
        certificate_reads: usize,
        certificate: Option<Result<CardCertificate, CertificateReadFailure>>,
        discovered_key_reference: Option<refineid_pkcs15::QualifiedKeyReference>,
        discovered_aid: Option<refineid_apdu::Aid>,
    }

    impl ScriptedTransport {
        fn new(
            public_responses: Vec<TransportOutcome>,
            credential_status: StatusWord,
            profile: CardKeyProfile,
        ) -> Self {
            Self {
                public_responses: public_responses.into(),
                public_commands: Vec::new(),
                credential_response: response(credential_status, Vec::new()),
                public_calls: 0,
                credential_calls: 0,
                credentials: Vec::new(),
                certificate_reads: 0,
                certificate: Some(Ok(CardCertificate::new(
                    profile,
                    CertificateDer::from_validated(SYNTHETIC_CERTIFICATE.to_vec()),
                ))),
                discovered_key_reference: None,
                discovered_aid: None,
            }
        }
    }

    impl CardTransport for ScriptedTransport {
        type Error = &'static str;

        fn transmit(&mut self, command: &CommandApdu) -> Result<TransportOutcome, Self::Error> {
            self.public_calls += 1;
            self.public_commands.push(command.as_bytes().to_vec());
            if self.public_calls <= PUBLIC_PREFLIGHT_CALLS {
                assert_eq!(
                    command.as_bytes().get(INSTRUCTION_OFFSET).copied(),
                    Some(VERIFY_INSTRUCTION)
                );
            }
            self.public_responses
                .pop_front()
                .ok_or("missing public response")
        }

        fn transmit_credential(
            &mut self,
            command: CredentialCommand,
        ) -> Result<TransportOutcome, Self::Error> {
            self.credential_calls += 1;
            let reference = command.expose_wire(|wire| {
                assert_eq!(
                    wire.get(INSTRUCTION_OFFSET).copied(),
                    Some(VERIFY_INSTRUCTION)
                );
                wire.get(REFERENCE_OFFSET).copied()
            });
            self.credentials.push((self.public_calls, reference));
            Ok(self.credential_response.clone())
        }
    }

    impl QualifiedCertificateSource for ScriptedTransport {
        fn read_qualified_certificate_for_signing(
            &mut self,
        ) -> Result<CardCertificate, CertificateReadFailure> {
            self.certificate_reads += 1;
            self.certificate
                .take()
                .expect("one scripted certificate read")
        }

        fn read_qualified_certificate_for_signing_with_discovery(
            &mut self,
        ) -> Result<crate::card_certificate::DiscoveredQualifiedCert, CertificateReadFailure>
        {
            let certificate = self.read_qualified_certificate_for_signing()?;
            Ok(crate::card_certificate::DiscoveredQualifiedCert {
                certificate,
                key_reference: self.discovered_key_reference,
                application_aid: self.discovered_aid.clone(),
            })
        }
    }

    fn retries(value: u8) -> PinRetries {
        PinRetries::from_nibble(value).expect("synthetic retry count fits")
    }

    fn status(retry_count: u8) -> StatusWord {
        StatusWord::PinIncorrect {
            retries: retries(retry_count),
        }
    }

    fn response(status: StatusWord, body: Vec<u8>) -> TransportOutcome {
        let [sw1, sw2] = status.as_u16().to_be_bytes();
        TransportOutcome::Response(ResponseApdu { body, sw1, sw2 })
    }

    fn success_script(profile: CardKeyProfile, signature_length: usize) -> ScriptedTransport {
        let safe = response(status(SAFE_RETRIES), Vec::new());
        ScriptedTransport::new(
            vec![
                safe.clone(),
                safe.clone(),
                safe,
                response(StatusWord::Success, Vec::new()),
                response(StatusWord::Success, Vec::new()),
                response(StatusWord::Success, vec![SIGNATURE_FILL; signature_length]),
            ],
            StatusWord::Success,
            profile,
        )
    }

    #[test]
    fn one_submission_matches_the_certificate_then_signs_once() {
        let mut transport = success_script(CardKeyProfile::Rsa3072, RSA_3072_SIG_BYTES);

        let result = qualified_sign(
            &mut transport,
            QualifiedSigningAlgorithm::RsaPkcs1Sha384,
            SYNTHETIC_PIN2.to_vec(),
            QualifiedSigningInput::Message(SYNTHETIC_CONTENT),
            SYNTHETIC_CERTIFICATE,
        )
        .expect("scripted qualified signature succeeds");

        assert_eq!(result.bytes.len(), RSA_3072_SIG_BYTES);
        assert_eq!(transport.certificate_reads, 1);
        assert_eq!(transport.credential_calls, 1);
        assert_eq!(transport.public_calls, FULL_RSA_PUBLIC_CALLS);
        assert!(transport.public_responses.is_empty());
        let digest = Sha384::of(SYNTHETIC_CONTENT).into_bytes();
        assert!(transport.public_commands[PSO_HASH_PUBLIC_COMMAND_INDEX].ends_with(&digest));
    }

    #[test]
    fn an_organization_card_enters_esign_before_pin2_and_signs_inline() {
        let safe = response(status(SAFE_RETRIES), Vec::new());
        let ok = response(StatusWord::Success, Vec::new());
        let mut transport = ScriptedTransport::new(
            vec![
                // The citizen PIN1 reference is absent on an organization
                // card; the organization PIN1 and PIN2 probes answer.
                response(StatusWord::ReferenceDataNotFound, Vec::new()),
                safe.clone(),
                safe.clone(),
                ok.clone(),
                ok.clone(),
                // The floor's PIN2 probe answers inside DF.ESIGN.
                safe,
                ok,
                response(
                    StatusWord::Success,
                    vec![SIGNATURE_FILL; RSA_3072_SIG_BYTES],
                ),
            ],
            StatusWord::Success,
            CardKeyProfile::Rsa3072,
        );

        let result = qualified_sign(
            &mut transport,
            QualifiedSigningAlgorithm::RsaPkcs1Sha384,
            SYNTHETIC_PIN2.to_vec(),
            QualifiedSigningInput::Message(SYNTHETIC_CONTENT),
            SYNTHETIC_CERTIFICATE,
        )
        .expect("scripted organization qualified signature succeeds");

        assert_eq!(result.bytes.len(), RSA_3072_SIG_BYTES);
        let instructions: Vec<Option<u8>> = transport
            .public_commands
            .iter()
            .map(|wire| wire.get(INSTRUCTION_OFFSET).copied())
            .collect();
        assert_eq!(
            instructions,
            [
                VERIFY_INS,
                VERIFY_INS,
                VERIFY_INS,
                SelectFile::INS,
                SelectFile::INS,
                VERIFY_INS,
                MSE_INS,
                PSO_INS
            ]
            .map(Some)
            .to_vec(),
            "probes, SELECT MF, SELECT DF.ESIGN, floor probe, MSE:Set, one inline PSO:CDS"
        );
        // PIN2 goes out only after both SELECTs, under the organization
        // reference.
        assert_eq!(
            transport.credentials,
            vec![(
                ORGANIZATION_PIN2_AFTER_PUBLIC_CALLS,
                Some(PinReferenceScheme::Organizational.reference(PinSlot::Pin2))
            )]
        );
        let digest = Sha384::of(SYNTHETIC_CONTENT).into_bytes();
        let signing = transport.public_commands.last().expect("a PSO:CDS");
        assert!(
            signing
                .windows(digest.len())
                .any(|window| window == digest.as_slice()),
            "the digest rides inline in PSO:CDS"
        );
    }

    #[test]
    fn prehashed_submission_signs_exact_digest() {
        let mut transport = success_script(CardKeyProfile::EcdsaP384, ECDSA_P384_SIG_BYTES);
        let digest = Sha384::of(SYNTHETIC_CONTENT).into_bytes();

        let result = qualified_sign(
            &mut transport,
            QualifiedSigningAlgorithm::EcdsaP384Sha384,
            SYNTHETIC_PIN2.to_vec(),
            QualifiedSigningInput::Prehashed(&digest),
            SYNTHETIC_CERTIFICATE,
        )
        .expect("scripted prehashed signature succeeds");

        assert_eq!(result.algorithm, QualifiedSigningAlgorithm::EcdsaP384Sha384);
        assert_eq!(result.bytes.len(), ECDSA_P384_SIG_BYTES);
        assert_eq!(transport.credential_calls, 1);
    }

    #[test]
    fn both_supported_profiles_have_fixed_signature_shapes() {
        for (algorithm, profile, signature_length) in [
            (
                QualifiedSigningAlgorithm::RsaPkcs1Sha384,
                CardKeyProfile::Rsa3072,
                RSA_3072_SIG_BYTES,
            ),
            (
                QualifiedSigningAlgorithm::EcdsaP384Sha384,
                CardKeyProfile::EcdsaP384,
                ECDSA_P384_SIG_BYTES,
            ),
        ] {
            let mut transport = success_script(profile, signature_length);

            let result = qualified_sign(
                &mut transport,
                algorithm,
                SYNTHETIC_PIN2.to_vec(),
                QualifiedSigningInput::Message(SYNTHETIC_CONTENT),
                SYNTHETIC_CERTIFICATE,
            )
            .expect("scripted profile succeeds");

            assert_eq!(result.algorithm, algorithm);
            assert_eq!(result.bytes.len(), signature_length);
            assert_eq!(transport.credential_calls, 1);
        }
    }

    #[test]
    fn the_retry_floor_refuses_before_certificate_or_credential_access() {
        let low = response(status(LOW_RETRIES), Vec::new());
        let mut transport = ScriptedTransport::new(
            vec![low.clone(), low],
            StatusWord::Success,
            CardKeyProfile::Rsa3072,
        );

        let result = qualified_sign(
            &mut transport,
            QualifiedSigningAlgorithm::RsaPkcs1Sha384,
            SYNTHETIC_PIN2.to_vec(),
            QualifiedSigningInput::Message(SYNTHETIC_CONTENT),
            SYNTHETIC_CERTIFICATE,
        );

        assert!(matches!(result, Err(QualifiedSignFailure::SafetyRefused)));
        assert_eq!(transport.certificate_reads, 0);
        assert_eq!(transport.credential_calls, 0);
    }

    #[test]
    fn a_blocked_pin2_reaches_the_card_and_its_answer_reports_blocked() {
        for blocked in [StatusWord::AuthenticationBlocked, status(NO_RETRIES)] {
            let safe = response(status(SAFE_RETRIES), Vec::new());
            let probe = response(blocked, Vec::new());
            let mut transport = ScriptedTransport::new(
                vec![safe, probe.clone(), probe],
                blocked,
                CardKeyProfile::Rsa3072,
            );

            let result = qualified_sign(
                &mut transport,
                QualifiedSigningAlgorithm::RsaPkcs1Sha384,
                SYNTHETIC_PIN2.to_vec(),
                QualifiedSigningInput::Message(SYNTHETIC_CONTENT),
                SYNTHETIC_CERTIFICATE,
            );

            assert!(matches!(result, Err(QualifiedSignFailure::PinLocked)));
            assert_eq!(transport.credential_calls, 1);
            assert_eq!(transport.public_calls, PUBLIC_CALLS_BEFORE_PIN2);
        }
    }

    #[test]
    fn a_counter_that_falls_below_the_floor_after_the_preflight_is_refused_as_a_safety_refusal() {
        for last_probe in [status(LOW_RETRIES), StatusWord::AuthenticationFailed] {
            let safe = response(status(SAFE_RETRIES), Vec::new());
            let mut transport = ScriptedTransport::new(
                vec![safe.clone(), safe, response(last_probe, Vec::new())],
                StatusWord::Success,
                CardKeyProfile::Rsa3072,
            );

            let result = qualified_sign(
                &mut transport,
                QualifiedSigningAlgorithm::RsaPkcs1Sha384,
                SYNTHETIC_PIN2.to_vec(),
                QualifiedSigningInput::Message(SYNTHETIC_CONTENT),
                SYNTHETIC_CERTIFICATE,
            );

            assert!(matches!(result, Err(QualifiedSignFailure::SafetyRefused)));
            assert_eq!(transport.credential_calls, 0);
        }
    }

    #[test]
    fn a_certificate_mismatch_refuses_before_pin2_is_sent() {
        let mut transport = success_script(CardKeyProfile::Rsa3072, RSA_3072_SIG_BYTES);

        let result = qualified_sign(
            &mut transport,
            QualifiedSigningAlgorithm::RsaPkcs1Sha384,
            SYNTHETIC_PIN2.to_vec(),
            QualifiedSigningInput::Message(SYNTHETIC_CONTENT),
            DIFFERENT_CERTIFICATE,
        );

        assert!(matches!(
            result,
            Err(QualifiedSignFailure::CertificateMismatch)
        ));
        assert_eq!(transport.certificate_reads, 1);
        assert_eq!(transport.credential_calls, 0);
        assert_eq!(transport.public_calls, PUBLIC_PREFLIGHT_CALLS);
    }

    #[test]
    fn a_profile_mismatch_refuses_before_pin2_is_sent() {
        let mut transport = success_script(CardKeyProfile::EcdsaP384, ECDSA_P384_SIG_BYTES);

        let result = qualified_sign(
            &mut transport,
            QualifiedSigningAlgorithm::RsaPkcs1Sha384,
            SYNTHETIC_PIN2.to_vec(),
            QualifiedSigningInput::Message(SYNTHETIC_CONTENT),
            SYNTHETIC_CERTIFICATE,
        );

        assert!(matches!(
            result,
            Err(QualifiedSignFailure::KeyProfileMismatch)
        ));
        assert_eq!(transport.credential_calls, 0);
    }

    #[test]
    fn a_wrong_pin2_stops_before_mse_and_is_never_replayed() {
        let safe = response(status(SAFE_RETRIES), Vec::new());
        let mut transport = ScriptedTransport::new(
            vec![safe.clone(), safe.clone(), safe],
            status(LOW_RETRIES),
            CardKeyProfile::Rsa3072,
        );

        let result = qualified_sign(
            &mut transport,
            QualifiedSigningAlgorithm::RsaPkcs1Sha384,
            SYNTHETIC_PIN2.to_vec(),
            QualifiedSigningInput::Message(SYNTHETIC_CONTENT),
            SYNTHETIC_CERTIFICATE,
        );

        assert!(matches!(
            result,
            Err(QualifiedSignFailure::WrongPin {
                retries_left: LOW_RETRIES
            })
        ));
        assert_eq!(transport.credential_calls, 1);
        assert_eq!(transport.public_calls, PUBLIC_CALLS_BEFORE_PIN2);
    }

    #[test]
    fn invalid_pin_or_overlong_content_never_touches_the_card() {
        let mut invalid_pin = success_script(CardKeyProfile::Rsa3072, RSA_3072_SIG_BYTES);
        let invalid_pin_result = qualified_sign(
            &mut invalid_pin,
            QualifiedSigningAlgorithm::RsaPkcs1Sha384,
            Vec::new(),
            QualifiedSigningInput::Message(SYNTHETIC_CONTENT),
            SYNTHETIC_CERTIFICATE,
        );
        assert!(matches!(
            invalid_pin_result,
            Err(QualifiedSignFailure::InvalidPin)
        ));
        assert_eq!(invalid_pin.public_calls, 0);
        assert_eq!(invalid_pin.credential_calls, 0);

        let mut oversized = success_script(CardKeyProfile::Rsa3072, RSA_3072_SIG_BYTES);
        let content = vec![
            SIGNATURE_FILL;
            MAXIMUM_QUALIFIED_SIGNING_CONTENT_LENGTH + SINGLE_EXCESS_BYTE_COUNT
        ];
        let oversized_result = qualified_sign(
            &mut oversized,
            QualifiedSigningAlgorithm::RsaPkcs1Sha384,
            SYNTHETIC_PIN2.to_vec(),
            QualifiedSigningInput::Message(&content),
            SYNTHETIC_CERTIFICATE,
        );
        assert!(matches!(
            oversized_result,
            Err(QualifiedSignFailure::Bridge)
        ));
        assert_eq!(oversized.public_calls, 0);
        assert_eq!(oversized.credential_calls, 0);

        let mut bad_digest = success_script(CardKeyProfile::Rsa3072, RSA_3072_SIG_BYTES);
        let bad_digest_result = qualified_sign(
            &mut bad_digest,
            QualifiedSigningAlgorithm::RsaPkcs1Sha384,
            SYNTHETIC_PIN2.to_vec(),
            QualifiedSigningInput::Prehashed(b"short"),
            SYNTHETIC_CERTIFICATE,
        );
        assert!(matches!(
            bad_digest_result,
            Err(QualifiedSignFailure::Bridge)
        ));
        assert_eq!(bad_digest.public_calls, 0);
        assert_eq!(bad_digest.credential_calls, 0);
    }

    #[test]
    fn unsupported_scheme_and_key_map_to_signing_rejected() {
        assert_eq!(
            super::map_unlock_error::<&str>(
                refineid_sign::QualifiedUnlockError::UnsupportedScheme(
                    refineid_sign::SignScheme::Estonian
                )
            ),
            QualifiedSignFailure::SigningRejected
        );
        assert_eq!(
            super::map_unlock_error::<&str>(
                refineid_sign::QualifiedUnlockError::Pin2ChangeRequired
            ),
            QualifiedSignFailure::Pin2ChangeRequired
        );
        assert_eq!(
            super::map_unlock_error::<&str>(refineid_sign::QualifiedUnlockError::Verify(
                refineid_auth::AuthError::Pin2ChangeRequired
            )),
            QualifiedSignFailure::Pin2ChangeRequired
        );
        assert_eq!(
            super::map_sign_error::<&str>(refineid_sign::SignError::UnsupportedKey {
                scheme: refineid_sign::SignScheme::Estonian,
                key: refineid_sign::KeyRef::Sign,
            }),
            QualifiedSignFailure::SigningRejected
        );
    }

    #[test]
    fn estonian_unchanged_pin2_refuses_before_sending_pin2() {
        const TAG_PIN_CHANGED_HI: u8 = 0xDF;
        const TAG_PIN_CHANGED_LO: u8 = 0x2F;
        const PIN_CHANGED_LEN: u8 = 0x01;
        const PIN_UNCHANGED: u8 = 0x00;
        let unchanged_tlv = vec![
            TAG_PIN_CHANGED_HI,
            TAG_PIN_CHANGED_LO,
            PIN_CHANGED_LEN,
            PIN_UNCHANGED,
        ];
        let mut transport = ScriptedTransport::new(
            vec![
                // Scheme resolution: Citizen 6A88, Organizational 6A88, Estonian 63C2
                response(StatusWord::ReferenceDataNotFound, Vec::new()),
                response(StatusWord::ReferenceDataNotFound, Vec::new()),
                response(status(SAFE_RETRIES), Vec::new()),
                // PIN 2 preflight: 63C2
                response(status(SAFE_RETRIES), Vec::new()),
                // unlock_qualified_key: PIN 2 retry-floor probe (63C2) + GET DATA DF 2F -> unchanged (00)
                response(status(SAFE_RETRIES), Vec::new()),
                response(StatusWord::Success, unchanged_tlv),
            ],
            StatusWord::Success,
            CardKeyProfile::EcdsaP384,
        );

        let result = qualified_sign(
            &mut transport,
            QualifiedSigningAlgorithm::EcdsaP384Sha384,
            SYNTHETIC_PIN2.to_vec(),
            QualifiedSigningInput::Message(SYNTHETIC_CONTENT),
            SYNTHETIC_CERTIFICATE,
        );

        assert!(matches!(
            result,
            Err(QualifiedSignFailure::Pin2ChangeRequired)
        ));
        assert_eq!(transport.credential_calls, 0);
        const CLA_ISO: u8 = 0x00;
        const INS_GET_DATA: u8 = 0xCB;
        const P1_PIN_INFO: u8 = 0x00;
        const P2_PIN_INFO: u8 = 0xFF;
        const LC_PIN2_QUERY: u8 = 0x05;
        const TAG_CRT_AT: u8 = 0xA0;
        const LEN_CRT_AT: u8 = 0x03;
        const TAG_PIN_REF: u8 = 0x83;
        const LEN_PIN_REF: u8 = 0x01;
        const PIN2_REF_ESTONIAN: u8 = 0x82;
        const LE_ANY: u8 = 0x00;
        const EXPECTED_GET_DATA: [u8; 11] = [
            CLA_ISO,
            INS_GET_DATA,
            P1_PIN_INFO,
            P2_PIN_INFO,
            LC_PIN2_QUERY,
            TAG_CRT_AT,
            LEN_CRT_AT,
            TAG_PIN_REF,
            LEN_PIN_REF,
            PIN2_REF_ESTONIAN,
            LE_ANY,
        ];
        const EXPECTED_PUBLIC_CALLS: usize = 6;
        const PIN2_FLOOR_PROBE_INDEX: usize = 4;
        const GET_DATA_INDEX: usize = 5;
        assert_eq!(transport.public_commands.len(), EXPECTED_PUBLIC_CALLS);
        assert_eq!(
            transport.public_commands[PIN2_FLOOR_PROBE_INDEX].get(INSTRUCTION_OFFSET),
            Some(&VERIFY_INSTRUCTION)
        );
        assert_eq!(
            transport.public_commands[PIN2_FLOOR_PROBE_INDEX].get(REFERENCE_OFFSET),
            Some(&PIN2_REF_ESTONIAN)
        );
        assert_eq!(
            transport.public_commands[GET_DATA_INDEX].as_slice(),
            &EXPECTED_GET_DATA
        );
    }

    #[test]
    fn estonian_alternate_aid_selects_qscd_aid_when_initial_pin2_absent_and_restores_pkcs15() {
        // Distinct EstEID 2025 QSCD AID (must differ from standard PKCS15_AID).
        const QSCD_AID: &[u8] = &[
            0xA0, 0x00, 0x00, 0x00, 0x77, 0x01, 0x08, 0x00, 0x07, 0x00, 0x00, 0xFE, 0x00, 0x00,
            0x01, 0x00,
        ];
        const QSCD_SELECT_INDEX: usize = 4;
        const TAG_PIN_CHANGED_HI: u8 = 0xDF;
        const TAG_PIN_CHANGED_LO: u8 = 0x2F;
        const PIN_CHANGED_LEN: u8 = 0x01;
        const PIN_UNCHANGED: u8 = 0x00;
        const PIN_CHANGED: u8 = 0x01;
        assert_ne!(QSCD_AID, refineid_pkcs15::PKCS15_AID);

        // 1. Unchanged PIN 2 in alternate QSCD AID refuses before VERIFY and restores PKCS15_AID.
        let mut unchanged_transport = ScriptedTransport::new(
            vec![
                // Scheme resolution: Citizen 6A88, Org 6A88, Estonian PIN 1 63C2
                response(StatusWord::ReferenceDataNotFound, Vec::new()),
                response(StatusWord::ReferenceDataNotFound, Vec::new()),
                response(status(SAFE_RETRIES), Vec::new()),
                // Initial PIN 2 probe under PKCS15_AID: absent (6A88) -> deferred to QSCD AID
                response(StatusWord::ReferenceDataNotFound, Vec::new()),
                // SELECT QSCD_AID -> 9000
                response(StatusWord::Success, Vec::new()),
                // Inside QSCD_AID: PIN 2 retry floor probe (63C2) + GET DATA DF 2F (unchanged)
                response(status(SAFE_RETRIES), Vec::new()),
                response(
                    StatusWord::Success,
                    vec![
                        TAG_PIN_CHANGED_HI,
                        TAG_PIN_CHANGED_LO,
                        PIN_CHANGED_LEN,
                        PIN_UNCHANGED,
                    ],
                ),
                // Restore PKCS15_AID -> 9000
                response(StatusWord::Success, Vec::new()),
            ],
            StatusWord::Success,
            CardKeyProfile::EcdsaP384,
        );
        unchanged_transport.discovered_aid =
            Some(refineid_apdu::Aid::from_slice(QSCD_AID).expect("valid QSCD AID"));

        let unchanged_result = qualified_sign(
            &mut unchanged_transport,
            QualifiedSigningAlgorithm::EcdsaP384Sha384,
            SYNTHETIC_PIN2.to_vec(),
            QualifiedSigningInput::Message(SYNTHETIC_CONTENT),
            SYNTHETIC_CERTIFICATE,
        );
        assert!(matches!(
            unchanged_result,
            Err(QualifiedSignFailure::Pin2ChangeRequired)
        ));
        assert_eq!(unchanged_transport.credential_calls, 0);
        assert!(unchanged_transport.public_commands[QSCD_SELECT_INDEX].ends_with(QSCD_AID));
        assert!(
            unchanged_transport
                .public_commands
                .last()
                .expect("restore select sent")
                .ends_with(refineid_pkcs15::PKCS15_AID)
        );

        // 2. Changed PIN 2 in alternate QSCD AID passes the DF 2F guard, verifies, signs
        // (MSE:Set + PSO:HASH + PSO:CDS), and restores PKCS15_AID.
        let mut changed_transport = ScriptedTransport::new(
            vec![
                response(StatusWord::ReferenceDataNotFound, Vec::new()),
                response(StatusWord::ReferenceDataNotFound, Vec::new()),
                response(status(SAFE_RETRIES), Vec::new()),
                response(StatusWord::ReferenceDataNotFound, Vec::new()),
                // SELECT QSCD_AID
                response(StatusWord::Success, Vec::new()),
                // PIN 2 floor probe + GET DATA DF 2F (changed = 01)
                response(status(SAFE_RETRIES), Vec::new()),
                response(
                    StatusWord::Success,
                    vec![
                        TAG_PIN_CHANGED_HI,
                        TAG_PIN_CHANGED_LO,
                        PIN_CHANGED_LEN,
                        PIN_CHANGED,
                    ],
                ),
                // MSE:Set + PSO:HASH + PSO:CDS
                response(StatusWord::Success, Vec::new()),
                response(StatusWord::Success, Vec::new()),
                response(
                    StatusWord::Success,
                    vec![SIGNATURE_FILL; ECDSA_P384_SIG_BYTES],
                ),
                // Restore PKCS15_AID after signing completes
                response(StatusWord::Success, Vec::new()),
            ],
            StatusWord::Success,
            CardKeyProfile::EcdsaP384,
        );
        changed_transport.discovered_aid =
            Some(refineid_apdu::Aid::from_slice(QSCD_AID).expect("valid QSCD AID"));

        let signature = qualified_sign(
            &mut changed_transport,
            QualifiedSigningAlgorithm::EcdsaP384Sha384,
            SYNTHETIC_PIN2.to_vec(),
            QualifiedSigningInput::Message(SYNTHETIC_CONTENT),
            SYNTHETIC_CERTIFICATE,
        )
        .expect("changed Estonian PIN 2 signs in QSCD AID");
        assert_eq!(signature.bytes.len(), ECDSA_P384_SIG_BYTES);
        assert_eq!(changed_transport.credential_calls, 1);
        assert!(changed_transport.public_commands[QSCD_SELECT_INDEX].ends_with(QSCD_AID));
        assert!(
            changed_transport
                .public_commands
                .last()
                .expect("restore select sent")
                .ends_with(refineid_pkcs15::PKCS15_AID)
        );

        // 3. Initial Remaining(1) in PKCS15_AID refuses immediately before cert discovery.
        let mut initial_low_transport = ScriptedTransport::new(
            vec![
                response(StatusWord::ReferenceDataNotFound, Vec::new()),
                response(StatusWord::ReferenceDataNotFound, Vec::new()),
                response(status(SAFE_RETRIES), Vec::new()),
                response(status(LOW_RETRIES), Vec::new()),
            ],
            StatusWord::Success,
            CardKeyProfile::EcdsaP384,
        );
        initial_low_transport.discovered_aid =
            Some(refineid_apdu::Aid::from_slice(QSCD_AID).expect("valid QSCD AID"));
        let initial_low = qualified_sign(
            &mut initial_low_transport,
            QualifiedSigningAlgorithm::EcdsaP384Sha384,
            SYNTHETIC_PIN2.to_vec(),
            QualifiedSigningInput::Message(SYNTHETIC_CONTENT),
            SYNTHETIC_CERTIFICATE,
        );
        assert!(matches!(
            initial_low,
            Err(QualifiedSignFailure::SafetyRefused)
        ));
        assert_eq!(initial_low_transport.certificate_reads, 0);
        assert_eq!(initial_low_transport.credential_calls, 0);
        assert!(
            !initial_low_transport
                .public_commands
                .iter()
                .any(|cmd| cmd.ends_with(QSCD_AID))
        );

        // 4. Absent PIN 2 in PKCS15_AID followed by Remaining(1) inside QSCD_AID refuses
        // with SafetyRefused, zero credentials, and restores PKCS15_AID.
        let mut qscd_low_transport = ScriptedTransport::new(
            vec![
                response(StatusWord::ReferenceDataNotFound, Vec::new()),
                response(StatusWord::ReferenceDataNotFound, Vec::new()),
                response(status(SAFE_RETRIES), Vec::new()),
                response(StatusWord::ReferenceDataNotFound, Vec::new()),
                // SELECT QSCD_AID
                response(StatusWord::Success, Vec::new()),
                // Inside QSCD_AID: PIN 2 has 1 remaining try -> SafetyRefused
                response(status(LOW_RETRIES), Vec::new()),
                // Restore PKCS15_AID
                response(StatusWord::Success, Vec::new()),
            ],
            StatusWord::Success,
            CardKeyProfile::EcdsaP384,
        );
        qscd_low_transport.discovered_aid =
            Some(refineid_apdu::Aid::from_slice(QSCD_AID).expect("valid QSCD AID"));
        let qscd_low = qualified_sign(
            &mut qscd_low_transport,
            QualifiedSigningAlgorithm::EcdsaP384Sha384,
            SYNTHETIC_PIN2.to_vec(),
            QualifiedSigningInput::Message(SYNTHETIC_CONTENT),
            SYNTHETIC_CERTIFICATE,
        );
        assert!(matches!(qscd_low, Err(QualifiedSignFailure::SafetyRefused)));
        assert_eq!(qscd_low_transport.credential_calls, 0);
        assert!(qscd_low_transport.public_commands[QSCD_SELECT_INDEX].ends_with(QSCD_AID));
        assert!(
            qscd_low_transport
                .public_commands
                .last()
                .expect("restore select sent")
                .ends_with(refineid_pkcs15::PKCS15_AID)
        );
    }
}
