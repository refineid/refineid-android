// Copyright 2026 Petri Koistinen. Licensed under the Apache License, Version 2.0.
package fi.refineid.android.passkey

import fi.refineid.android.core.NativeAuthenticationCertificate
import fi.refineid.android.core.NativeCardKeyProfile
import fi.refineid.android.core.P384EcdsaSignature
import fi.refineid.android.testutil.TestCertificates
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.Base64

class PasskeyCeremonyResponsesTest {
    @Test
    fun `an assertion carries the card signature in DER over the signed message`() {
        val card = cardKey()
        val options =
            PasskeyAssertionOptions(
                relyingPartyId = REPLYING_PARTY,
                allowedCredentialIds = emptyList(),
            )
        val clientDataHash =
            ClientDataHash.of(
                MessageDigest.getInstance(SHA_256).digest(CLIENT_DATA.toByteArray()),
            )!!
        try {
            val json =
                PasskeyCeremonyResponses.assertion(
                    card.certificate,
                    options,
                    clientDataHash,
                    CLIENT_DATA,
                    { USER_HANDLE.toByteArray(Charsets.UTF_8) },
                ) { _, digest -> card.sign(digest) }!!

            val response = JSONObject(json).getJSONObject("response")
            val authenticatorData = decode(response.getString("authenticatorData"))
            val signature = decode(response.getString("signature"))
            val message = authenticatorData + clientDataHash.copyBytes()
            val digest = MessageDigest.getInstance(SHA_384).digest(message)

            val verifier = Signature.getInstance(JCA_ECDSA_OVER_DIGEST)
            verifier.initVerify(card.subject.public)
            verifier.update(digest)
            assertTrue(verifier.verify(signature))
            assertEquals(
                USER_HANDLE,
                String(decode(response.getString("userHandle")), Charsets.UTF_8),
            )
        } finally {
            card.certificate.close()
        }
    }

    @Test
    fun `a discoverable assertion without a stored account handle is refused`() {
        val card = cardKey()
        val options =
            PasskeyAssertionOptions(
                relyingPartyId = REPLYING_PARTY,
                allowedCredentialIds = emptyList(),
            )
        try {
            val json =
                PasskeyCeremonyResponses.assertion(
                    card.certificate,
                    options,
                    clientDataHash(),
                    CLIENT_DATA,
                    { null },
                ) { _, digest -> card.sign(digest) }
            assertNull(json)
        } finally {
            card.certificate.close()
        }
    }

    @Test
    fun `a raw signature of the wrong length is refused`() {
        val card = cardKey()
        val options =
            PasskeyAssertionOptions(
                relyingPartyId = REPLYING_PARTY,
                allowedCredentialIds = emptyList(),
            )
        try {
            val json =
                PasskeyCeremonyResponses.assertion(
                    card.certificate,
                    options,
                    clientDataHash(),
                    CLIENT_DATA,
                    { USER_HANDLE.toByteArray(Charsets.UTF_8) },
                ) { _, _ -> ByteArray(SHORT_SIGNATURE_LENGTH) }
            assertNull(json)
        } finally {
            card.certificate.close()
        }
    }

    @Test
    fun `a registration whose credential the site already holds is refused`() {
        val card = cardKey()
        try {
            val spki = requireNotNull(PasskeyCeremonyResponses.publicKeySpki(card.certificate))
            val outcome =
                PasskeyCeremonyResponses.registration(
                    card.certificate,
                    creationOptions(excluded = listOf(PasskeyProtocol.credentialId(spki, REPLYING_PARTY))),
                    CLIENT_DATA,
                )
            assertEquals(PasskeyRegistrationOutcome.CredentialExcluded, outcome)
        } finally {
            card.certificate.close()
        }
    }

    @Test
    fun `a registration offering only an algorithm this card cannot sign is refused`() {
        val card = cardKey()
        try {
            val outcome =
                PasskeyCeremonyResponses.registration(
                    card.certificate,
                    creationOptions(algorithms = listOf(PasskeyAlgorithm.RS256)),
                    CLIENT_DATA,
                )
            assertEquals(PasskeyRegistrationOutcome.AlgorithmNotOffered, outcome)
        } finally {
            card.certificate.close()
        }
    }

    @Test
    fun `a registration returns a none attestation for the card key`() {
        val card = cardKey()
        try {
            val outcome =
                PasskeyCeremonyResponses.registration(
                    card.certificate,
                    creationOptions(),
                    CLIENT_DATA,
                )
            val registration = (outcome as PasskeyRegistrationOutcome.Registered).registration
            val response = JSONObject(registration.json).getJSONObject("response")
            assertTrue(
                String(decode(response.getString("attestationObject")), Charsets.ISO_8859_1)
                    .contains(PASSKEY_ATTESTATION_FORMAT_NONE),
            )
            assertEquals(
                PasskeyAlgorithm.ES384.coseId,
                response.getInt("publicKeyAlgorithm"),
            )
        } finally {
            card.certificate.close()
        }
    }

    private fun clientDataHash(): ClientDataHash =
        ClientDataHash.of(MessageDigest.getInstance(SHA_256).digest(CLIENT_DATA.toByteArray()))!!

    private fun creationOptions(
        algorithms: List<PasskeyAlgorithm> = listOf(PasskeyAlgorithm.ES384),
        excluded: List<ByteArray> = emptyList(),
    ) = PasskeyCreationOptions(
        relyingPartyId = REPLYING_PARTY,
        ownedUserId = USER_HANDLE.toByteArray(Charsets.UTF_8),
        algorithms = algorithms,
        excludedCredentialIds = excluded,
    )

    /** A synthetic P-384 card certificate, its subject key, and its signature over a digest. */
    private class CardKey(
        val subject: KeyPair,
        val certificate: NativeAuthenticationCertificate,
    ) {
        fun sign(digest: ByteArray): ByteArray {
            val signer = Signature.getInstance(JCA_ECDSA_OVER_DIGEST)
            signer.initSign(subject.private)
            signer.update(digest)
            return P384EcdsaSignature.fromDer(signer.sign())
        }
    }

    private fun cardKey(): CardKey {
        val generator = KeyPairGenerator.getInstance(EC_ALGORITHM)
        generator.initialize(ECGenParameterSpec(EC_CURVE))
        val subject = generator.generateKeyPair()
        val issuer = generator.generateKeyPair()
        return CardKey(
            subject,
            NativeAuthenticationCertificate(
                keyProfile = NativeCardKeyProfile.ECDSA_P384,
                ownedDer =
                    TestCertificates.certificate(
                        subjectCommonName = SUBJECT_COMMON_NAME,
                        subjectKey = subject,
                        issuerCommonName = ISSUER_COMMON_NAME,
                        issuerKey = issuer,
                        serialNumber = SERIAL_NUMBER,
                        notBefore = NOT_BEFORE,
                        notAfter = NOT_AFTER,
                        certificateAuthority = false,
                    ),
            ),
        )
    }

    private fun decode(text: String): ByteArray = Base64.getUrlDecoder().decode(text)

    private companion object {
        private const val EC_ALGORITHM = "EC"
        private const val EC_CURVE = "secp384r1"
        private const val JCA_ECDSA_OVER_DIGEST = "NONEwithECDSA"
        private const val SHA_256 = "SHA-256"
        private const val SHA_384 = "SHA-384"
        private val REPLYING_PARTY = requireNotNull(RelyingPartyId.of("example.test"))
        private const val SUBJECT_COMMON_NAME = "synthetic subject"
        private const val ISSUER_COMMON_NAME = "synthetic issuer"
        private const val SERIAL_NUMBER = 1
        private const val NOT_BEFORE = "20260101000000Z"
        private const val NOT_AFTER = "20270101000000Z"
        private const val CLIENT_DATA = "{\"type\":\"webauthn.get\"}"
        private const val USER_HANDLE = "account-handle"

        /** One byte short of the card's P-384 signature. */
        private const val SHORT_SIGNATURE_LENGTH = 95
    }
}
