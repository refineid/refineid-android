// Copyright 2026 Petri Koistinen. Licensed under the Apache License, Version 2.0.
package fi.refineid.android.passkey

import fi.refineid.android.core.NativeAuthenticationCertificate
import java.security.MessageDigest
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate

/** What a registration returns: the response JSON and the derived identifier it stores the handle under. */
internal class PasskeyRegistration(
    val json: String,
    val credentialId: ByteArray,
)

/** What a registration produced: the response, or the reason the card cannot serve this site. */
internal sealed class PasskeyRegistrationOutcome {
    class Registered(
        val registration: PasskeyRegistration,
    ) : PasskeyRegistrationOutcome()

    /** The site offers no algorithm the card's key can sign for, so no credential is made. */
    data object AlgorithmNotOffered : PasskeyRegistrationOutcome()

    /** The site already holds this card's credential and says so: a second enrollment is refused. */
    data object CredentialExcluded : PasskeyRegistrationOutcome()

    /** The card's certificate could not be turned into a public key. */
    data object CardUnreadable : PasskeyRegistrationOutcome()
}

/**
 * Builds the WebAuthn responses from the card's authentication certificate.
 * The signature comes from a caller-supplied operation, so the card, its PIN
 * and its session stay with the ceremony that owns them.
 */
internal object PasskeyCeremonyResponses {
    private const val X509_CERTIFICATE_TYPE = "X.509"

    /** A `none`-attestation registration for the card's key, or the reason the card cannot serve the site. */
    fun registration(
        certificate: NativeAuthenticationCertificate,
        options: PasskeyCreationOptions,
        serializedClientData: String,
    ): PasskeyRegistrationOutcome {
        val spki = publicKeySpki(certificate) ?: return PasskeyRegistrationOutcome.CardUnreadable
        val coseKey = PasskeyCosePublicKey.fromSpki(spki) ?: return PasskeyRegistrationOutcome.CardUnreadable
        if (coseKey.algorithm !in options.algorithms) {
            return PasskeyRegistrationOutcome.AlgorithmNotOffered
        }
        val credentialId = PasskeyProtocol.credentialId(spki, options.relyingPartyId)
        if (options.excludedCredentialIds.any { excluded -> excluded.contentEquals(credentialId) }) {
            return PasskeyRegistrationOutcome.CredentialExcluded
        }
        val authenticatorData =
            PasskeyProtocol.attestedAuthenticatorData(options.relyingPartyId, credentialId, coseKey)
        return PasskeyRegistrationOutcome.Registered(
            PasskeyRegistration(
                PasskeyResponse.creation(
                    credentialId,
                    PasskeyProtocol.noneAttestationObject(authenticatorData),
                    authenticatorData,
                    spki.copyBytes(),
                    coseKey.algorithm.coseId,
                    serializedClientData,
                ),
                credentialId,
            ),
        )
    }

    /**
     * An assertion for the site's request, or null when the site named another
     * card's credential or the card would not sign. [sign] receives the
     * algorithm and the digest the card signs.
     */
    fun assertion(
        certificate: NativeAuthenticationCertificate,
        options: PasskeyAssertionOptions,
        clientDataHash: ClientDataHash,
        serializedClientData: String,
        userHandle: (ByteArray) -> ByteArray?,
        sign: (PasskeyAlgorithm, ByteArray) -> ByteArray?,
    ): String? {
        val spki = publicKeySpki(certificate) ?: return null
        val coseKey = PasskeyCosePublicKey.fromSpki(spki) ?: return null
        val credentialId = PasskeyProtocol.credentialId(spki, options.relyingPartyId)
        val offered = options.allowedCredentialIds
        if (offered.isNotEmpty() && offered.none { it.contentEquals(credentialId) }) {
            return null
        }
        val handle = userHandle(credentialId)
        // A discoverable assertion names no credential, so the account handle is the
        // only account the relying party can be shown; without one there is nothing
        // to answer with.
        if (offered.isEmpty() && (handle == null || handle.isEmpty())) {
            return null
        }
        val authenticatorData = PasskeyProtocol.assertionAuthenticatorData(options.relyingPartyId)
        val message = PasskeyProtocol.signatureMessage(authenticatorData, clientDataHash)
        val digest = MessageDigest.getInstance(coseKey.algorithm.signing.digest.jcaName).digest(message)
        val rawSignature = sign(coseKey.algorithm, digest) ?: return null
        val signature =
            try {
                if (!coseKey.algorithm.acceptsSignatureLength(rawSignature.size)) {
                    return null
                }
                coseKey.algorithm.encodeSignature(rawSignature)
            } finally {
                rawSignature.fill(0)
            }
        return PasskeyResponse.assertion(
            credentialId,
            authenticatorData,
            signature,
            serializedClientData,
            handle,
        )
    }

    /** The public key of the card's authentication certificate. */
    fun publicKeySpki(certificate: NativeAuthenticationCertificate): CardPublicKeySpki? =
        try {
            val der = certificate.copyDer()
            val parsed =
                CertificateFactory
                    .getInstance(X509_CERTIFICATE_TYPE)
                    .generateCertificate(der.inputStream()) as X509Certificate
            CardPublicKeySpki.of(parsed.publicKey.encoded)
        } catch (_: java.security.cert.CertificateException) {
            null
        }
}
