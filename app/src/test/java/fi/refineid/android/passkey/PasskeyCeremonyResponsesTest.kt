// Copyright 2026 Petri Koistinen. Licensed under the Apache License, Version 2.0.
package fi.refineid.android.passkey

import fi.refineid.android.core.NativeAuthenticationCertificate
import fi.refineid.android.core.NativeCardKeyProfile
import fi.refineid.android.core.P384EcdsaSignature
import fi.refineid.android.testutil.TestCertificates
import org.json.JSONObject
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.Base64

class PasskeyCeremonyResponsesTest {
    @Test
    fun `an assertion carries the card signature in DER over the signed message`() {
        val generator = KeyPairGenerator.getInstance(EC_ALGORITHM)
        generator.initialize(ECGenParameterSpec(EC_CURVE))
        val subjectKey = generator.generateKeyPair()
        val issuerKey = generator.generateKeyPair()
        val certificate =
            NativeAuthenticationCertificate(
                keyProfile = NativeCardKeyProfile.ECDSA_P384,
                ownedDer =
                    TestCertificates.certificate(
                        subjectCommonName = SUBJECT_COMMON_NAME,
                        subjectKey = subjectKey,
                        issuerCommonName = ISSUER_COMMON_NAME,
                        issuerKey = issuerKey,
                        serialNumber = SERIAL_NUMBER,
                        notBefore = NOT_BEFORE,
                        notAfter = NOT_AFTER,
                        certificateAuthority = false,
                    ),
            )
        val options =
            PasskeyAssertionOptions(
                relyingPartyId = RelyingPartyId.of(RELYING_PARTY)!!,
                allowedCredentialIds = emptyList(),
            )
        val serializedClientData = CLIENT_DATA
        val clientDataHash =
            ClientDataHash.of(
                MessageDigest.getInstance(SHA_256).digest(serializedClientData.toByteArray()),
            )!!

        val json =
            PasskeyCeremonyResponses.assertion(
                certificate,
                options,
                clientDataHash,
                serializedClientData,
                { null },
            ) { _, digest ->
                val signer = Signature.getInstance(JCA_ECDSA_OVER_DIGEST)
                signer.initSign(subjectKey.private)
                signer.update(digest)
                P384EcdsaSignature.fromDer(signer.sign())
            }!!
        certificate.close()

        val response = JSONObject(json).getJSONObject("response")
        val authenticatorData = decode(response.getString("authenticatorData"))
        val signature = decode(response.getString("signature"))
        val message = authenticatorData + clientDataHash.copyBytes()
        val digest = MessageDigest.getInstance(SHA_384).digest(message)

        val verifier = Signature.getInstance(JCA_ECDSA_OVER_DIGEST)
        verifier.initVerify(subjectKey.public)
        verifier.update(digest)
        assertTrue(verifier.verify(signature))
    }

    private fun decode(text: String): ByteArray = Base64.getUrlDecoder().decode(text)

    private companion object {
        private const val EC_ALGORITHM = "EC"
        private const val EC_CURVE = "secp384r1"
        private const val JCA_ECDSA_OVER_DIGEST = "NONEwithECDSA"
        private const val SHA_256 = "SHA-256"
        private const val SHA_384 = "SHA-384"
        private const val RELYING_PARTY = "example.test"
        private const val SUBJECT_COMMON_NAME = "synthetic subject"
        private const val ISSUER_COMMON_NAME = "synthetic issuer"
        private const val SERIAL_NUMBER = 1
        private const val NOT_BEFORE = "20260101000000Z"
        private const val NOT_AFTER = "20270101000000Z"
        private const val CLIENT_DATA = "{\"type\":\"webauthn.get\"}"
    }
}
