// Copyright 2026 Petri Koistinen. Licensed under the Apache License, Version 2.0.
package fi.refineid.android.passkey

import fi.refineid.android.core.P384EcdsaSignature
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.interfaces.RSAPublicKey
import java.security.spec.ECGenParameterSpec

class PasskeyProtocolTest {
    @Test
    fun derivesTheSameCredentialIdentifierFromTheSameCardAndSite() {
        val spki = CardPublicKeySpki.of(cardKey.public.encoded)!!
        val relyingParty = RelyingPartyId.of(RELYING_PARTY)!!

        val first = PasskeyProtocol.credentialId(spki, relyingParty)
        val second = PasskeyProtocol.credentialId(spki, relyingParty)

        assertEquals(PASSKEY_CREDENTIAL_ID_LENGTH_BYTES, first.size)
        assertArrayEquals(first, second)
    }

    @Test
    fun oneCardYieldsADifferentCredentialIdentifierPerSite() {
        val spki = CardPublicKeySpki.of(cardKey.public.encoded)!!

        val first = PasskeyProtocol.credentialId(spki, RelyingPartyId.of("example.fi")!!)
        val second = PasskeyProtocol.credentialId(spki, RelyingPartyId.of("example.se")!!)

        assertNotEquals(first.toList(), second.toList())
    }

    @Test
    fun theCredentialIdentifierIsTheDocumentedDigest() {
        val spki = CardPublicKeySpki.of(cardKey.public.encoded)!!
        val expected =
            MessageDigest
                .getInstance("SHA-256")
                .apply {
                    update(PASSKEY_CREDENTIAL_ID_LABEL.toByteArray(Charsets.UTF_8))
                    update(spki.copyBytes())
                    update(RELYING_PARTY.toByteArray(Charsets.UTF_8))
                }.digest()

        assertArrayEquals(expected, PasskeyProtocol.credentialId(spki, RelyingPartyId.of(RELYING_PARTY)!!))
    }

    @Test
    fun aRsaCardKeyBecomesAnRs256CoseKey() {
        val key = PasskeyCosePublicKey.fromSpki(CardPublicKeySpki.of(rsaKey.public.encoded)!!)!!

        assertEquals(PasskeyAlgorithm.RS256, key.algorithm)
        assertArrayEquals(expectedRsaCose, key.encode())
        assertTrue(key.matches(rsaKey.public))
        assertFalse(key.matches(cardKey.public))
    }

    @Test
    fun aP384CardKeyBecomesAnEs384CoseKey() {
        val key = PasskeyCosePublicKey.fromSpki(CardPublicKeySpki.of(cardKey.public.encoded)!!)!!

        assertEquals(PasskeyAlgorithm.ES384, key.algorithm)
        assertArrayEquals(expectedP384Cose, key.encode())
        assertTrue(key.matches(cardKey.public))
        assertFalse(key.matches(rsaKey.public))
    }

    @Test
    fun aKeyProfileTheCardDoesNotHaveIsRefused() {
        val shortRsa =
            KeyPairGenerator
                .getInstance("RSA")
                .apply { initialize(SHORT_RSA_BITS) }
                .generateKeyPair()
        val wrongCurve =
            KeyPairGenerator
                .getInstance("EC")
                .apply { initialize(ECGenParameterSpec(P256_CURVE)) }
                .generateKeyPair()

        assertNull(PasskeyCosePublicKey.fromSpki(CardPublicKeySpki.of(shortRsa.public.encoded)!!))
        assertNull(PasskeyCosePublicKey.fromSpki(CardPublicKeySpki.of(wrongCurve.public.encoded)!!))
    }

    @Test
    fun aKeyThatIsNotSpkiIsRefused() {
        assertNull(PasskeyCosePublicKey.fromSpki(CardPublicKeySpki.of(NOT_A_PUBLIC_KEY)!!))
    }

    @Test
    fun attestedAuthenticatorDataCarriesTheFlagsAndTheCredential() {
        val relyingParty = RelyingPartyId.of(RELYING_PARTY)!!
        val credentialId = PasskeyProtocol.credentialId(CardPublicKeySpki.of(cardKey.public.encoded)!!, relyingParty)
        val coseKey = PasskeyCosePublicKey.fromSpki(CardPublicKeySpki.of(cardKey.public.encoded)!!)!!

        val data = PasskeyProtocol.attestedAuthenticatorData(relyingParty, credentialId, coseKey)

        val expectedLength =
            PASSKEY_RP_ID_HASH_LENGTH_BYTES +
                PASSKEY_FLAGS_LENGTH_BYTES +
                PASSKEY_SIGNATURE_COUNTER_LENGTH_BYTES +
                PASSKEY_AAGUID_LENGTH_BYTES +
                PASSKEY_CREDENTIAL_ID_LENGTH_FIELD_BYTES +
                credentialId.size +
                coseKey.encode().size
        assertEquals(expectedLength, data.size)
        assertArrayEquals(
            PasskeyProtocol.relyingPartyIdHash(relyingParty),
            data.copyOfRange(0, PASSKEY_RP_ID_HASH_LENGTH_BYTES),
        )
        val flags = data[PASSKEY_RP_ID_HASH_LENGTH_BYTES].toInt()
        assertTrue(flags and PASSKEY_FLAG_USER_PRESENT != 0)
        assertTrue(flags and PASSKEY_FLAG_USER_VERIFIED != 0)
        assertTrue(flags and PASSKEY_FLAG_ATTESTED_CREDENTIAL_DATA != 0)
        val credentialOffset =
            PASSKEY_RP_ID_HASH_LENGTH_BYTES +
                PASSKEY_FLAGS_LENGTH_BYTES +
                PASSKEY_SIGNATURE_COUNTER_LENGTH_BYTES +
                PASSKEY_AAGUID_LENGTH_BYTES +
                PASSKEY_CREDENTIAL_ID_LENGTH_FIELD_BYTES
        assertArrayEquals(credentialId, data.copyOfRange(credentialOffset, credentialOffset + credentialId.size))
    }

    @Test
    fun assertionAuthenticatorDataHasNoAttestedCredentialData() {
        val relyingParty = RelyingPartyId.of(RELYING_PARTY)!!

        val data = PasskeyProtocol.assertionAuthenticatorData(relyingParty)

        val expectedLength =
            PASSKEY_RP_ID_HASH_LENGTH_BYTES +
                PASSKEY_FLAGS_LENGTH_BYTES +
                PASSKEY_SIGNATURE_COUNTER_LENGTH_BYTES
        assertEquals(expectedLength, data.size)
        assertEquals(
            (PASSKEY_FLAG_USER_PRESENT or PASSKEY_FLAG_USER_VERIFIED).toByte(),
            data[PASSKEY_RP_ID_HASH_LENGTH_BYTES],
        )
        val counterOffset = PASSKEY_RP_ID_HASH_LENGTH_BYTES + PASSKEY_FLAGS_LENGTH_BYTES
        assertArrayEquals(
            ByteArray(PASSKEY_SIGNATURE_COUNTER_LENGTH_BYTES),
            data.copyOfRange(counterOffset, counterOffset + PASSKEY_SIGNATURE_COUNTER_LENGTH_BYTES),
        )
    }

    @Test
    fun theAttestationObjectStatesNoneAndCarriesTheAuthenticatorData() {
        val authenticatorData = byteArrayOf(7, 8, 9)

        assertArrayEquals(expectedNoneAttestationObject, PasskeyProtocol.noneAttestationObject(authenticatorData))
    }

    @Test
    fun theSignatureMessageIsTheAuthenticatorDataFollowedByTheClientDataHash() {
        val authenticatorData = byteArrayOf(1, 2, 3)
        val clientDataHash =
            ClientDataHash.of(
                ByteArray(PASSKEY_CREDENTIAL_ID_LENGTH_BYTES) { index -> index.toByte() },
            )!!

        val message = PasskeyProtocol.signatureMessage(authenticatorData, clientDataHash)

        assertArrayEquals(authenticatorData + clientDataHash.copyBytes(), message)
    }

    @Test
    fun anEcdsaSignatureIsCarriedInTheDerFormWebAuthnNames() {
        val generator = KeyPairGenerator.getInstance("EC")
        generator.initialize(ECGenParameterSpec("secp384r1"))
        val keyPair = generator.generateKeyPair()
        val message = "authenticator data with its client data hash".toByteArray(Charsets.UTF_8)
        val signer = Signature.getInstance("SHA384withECDSA")
        signer.initSign(keyPair.private)
        signer.update(message)
        val raw = P384EcdsaSignature.fromDer(signer.sign())

        val encoded = PasskeyAlgorithm.ES384.encodeSignature(raw)

        val verifier = Signature.getInstance("SHA384withECDSA")
        verifier.initVerify(keyPair.public)
        verifier.update(message)
        assertTrue(verifier.verify(encoded))
    }

    @Test
    fun aCredentialIdentifierLongerThanTheLengthFieldIsRefused() {
        val relyingParty = RelyingPartyId.of(RELYING_PARTY)!!
        val coseKey = PasskeyCosePublicKey.fromSpki(CardPublicKeySpki.of(cardKey.public.encoded)!!)!!

        assertThrows(IllegalArgumentException::class.java) {
            PasskeyProtocol.attestedAuthenticatorData(
                relyingParty,
                ByteArray(MAXIMUM_CREDENTIAL_ID_LENGTH + 1),
                coseKey,
            )
        }
    }

    @Test
    fun aRelyingPartyIdentifierMustBeADottedLowerCaseName() {
        assertTrue(RelyingPartyId.of(RELYING_PARTY) != null)
        listOf("", "Example.fi", "example fi", "example..fi", ".example.fi", "example.fi.", "example.fi/path")
            .forEach { candidate ->
                assertNull(candidate, RelyingPartyId.of(candidate))
            }
    }

    @Test
    fun aClientDataHashMustBeSha256Sized() {
        assertNull(ClientDataHash.of(ByteArray(PASSKEY_CREDENTIAL_ID_LENGTH_BYTES - 1)))
        assertNull(ClientDataHash.of(ByteArray(PASSKEY_CREDENTIAL_ID_LENGTH_BYTES + 1)))
        assertEquals(
            ClientDataHash.of(ByteArray(PASSKEY_CREDENTIAL_ID_LENGTH_BYTES))?.length,
            PASSKEY_CREDENTIAL_ID_LENGTH_BYTES,
        )
    }

    @Test
    fun anEmptyCardKeyIsRefused() {
        assertNull(CardPublicKeySpki.of(ByteArray(0)))
    }

    private companion object {
        /** A P-384 coordinate as the fixed-width field COSE carries. */
        fun java.math.BigInteger.paddedUnsignedBytes(width: Int): ByteArray {
            val bytes = toByteArray().dropWhile { it == 0.toByte() }.toByteArray()
            return ByteArray(width).also { padded ->
                bytes.copyInto(padded, destinationOffset = width - bytes.size)
            }
        }

        const val RELYING_PARTY = "example.fi"
        const val SHORT_RSA_BITS = 2_048
        const val P256_CURVE = "secp256r1"
        const val MAXIMUM_CREDENTIAL_ID_LENGTH = 0xFFFF
        val NOT_A_PUBLIC_KEY = byteArrayOf(1, 2, 3)

        // RFC 8949 section 3: map(3) is 0xA3, text(3) 0x63, text(4) 0x64, text(7) 0x67,
        // text(8) 0x68, byte string(3) 0x43 and an empty map is 0xA0.
        const val CBOR_MAP_OF_THREE = 0xA3
        const val CBOR_TEXT_OF_THREE = 0x63
        const val CBOR_TEXT_OF_FOUR = 0x64
        const val CBOR_TEXT_OF_SEVEN = 0x67
        const val CBOR_TEXT_OF_EIGHT = 0x68
        const val CBOR_BYTES_OF_THREE = 0x43
        const val CBOR_EMPTY_MAP = 0xA0

        val cardKey: KeyPair by lazy {
            KeyPairGenerator
                .getInstance("EC")
                .apply { initialize(ECGenParameterSpec("secp384r1")) }
                .generateKeyPair()
        }

        val rsaKey: KeyPair by lazy {
            KeyPairGenerator
                .getInstance("RSA")
                .apply { initialize(PASSKEY_RSA_3072_MODULUS_LENGTH_BYTES * Byte.SIZE_BITS) }
                .generateKeyPair()
        }

        val expectedNoneAttestationObject: ByteArray by lazy {
            val authenticatorData = byteArrayOf(7, 8, 9)
            byteArrayOf(
                CBOR_MAP_OF_THREE.toByte(),
                CBOR_TEXT_OF_THREE.toByte(),
                'f'.code.toByte(),
                'm'.code.toByte(),
                't'.code.toByte(),
                CBOR_TEXT_OF_FOUR.toByte(),
                'n'.code.toByte(),
                'o'.code.toByte(),
                'n'.code.toByte(),
                'e'.code.toByte(),
                CBOR_TEXT_OF_SEVEN.toByte(),
                'a'.code.toByte(),
                't'.code.toByte(),
                't'.code.toByte(),
                'S'.code.toByte(),
                't'.code.toByte(),
                'm'.code.toByte(),
                't'.code.toByte(),
                CBOR_EMPTY_MAP.toByte(),
                CBOR_TEXT_OF_EIGHT.toByte(),
                'a'.code.toByte(),
                'u'.code.toByte(),
                't'.code.toByte(),
                'h'.code.toByte(),
                'D'.code.toByte(),
                'a'.code.toByte(),
                't'.code.toByte(),
                'a'.code.toByte(),
                CBOR_BYTES_OF_THREE.toByte(),
            ) + authenticatorData
        }

        val expectedRsaCose: ByteArray by lazy {
            val key = rsaKey.public as RSAPublicKey
            val modulus =
                key.modulus
                    .toByteArray()
                    .dropWhile { it == 0.toByte() }
                    .toByteArray()
            val exponent =
                key.publicExponent
                    .toByteArray()
                    .dropWhile { it == 0.toByte() }
                    .toByteArray()
            Cbor.encode(
                Cbor.Map(
                    listOf(
                        Cbor.Unsigned(COSE_KEY_TYPE_LABEL.toLong()) to Cbor.Unsigned(COSE_KEY_TYPE_RSA.toLong()),
                        Cbor.Unsigned(COSE_ALGORITHM_LABEL.toLong()) to Cbor.Negative(COSE_ALGORITHM_RS256.toLong()),
                        Cbor.Negative(COSE_RSA_MODULUS_LABEL.toLong()) to Cbor.Bytes(modulus),
                        Cbor.Negative(COSE_RSA_EXPONENT_LABEL.toLong()) to Cbor.Bytes(exponent),
                    ),
                ),
            )
        }

        val expectedP384Cose: ByteArray by lazy {
            val key = cardKey.public as ECPublicKey
            val x = key.w.affineX.paddedUnsignedBytes(PASSKEY_P384_COORDINATE_LENGTH_BYTES)
            val y = key.w.affineY.paddedUnsignedBytes(PASSKEY_P384_COORDINATE_LENGTH_BYTES)
            Cbor.encode(
                Cbor.Map(
                    listOf(
                        Cbor.Unsigned(COSE_KEY_TYPE_LABEL.toLong()) to Cbor.Unsigned(COSE_KEY_TYPE_EC2.toLong()),
                        Cbor.Unsigned(COSE_ALGORITHM_LABEL.toLong()) to Cbor.Negative(COSE_ALGORITHM_ES384.toLong()),
                        Cbor.Negative(COSE_CURVE_LABEL.toLong()) to Cbor.Unsigned(COSE_CURVE_P384.toLong()),
                        Cbor.Negative(COSE_X_COORDINATE_LABEL.toLong()) to Cbor.Bytes(x),
                        Cbor.Negative(COSE_Y_COORDINATE_LABEL.toLong()) to Cbor.Bytes(y),
                    ),
                ),
            )
        }
    }
}
