// Copyright 2026 Petri Koistinen. Licensed under the Apache License, Version 2.0.
package fi.refineid.android.passkey

import fi.refineid.android.core.AuthenticationSigningAlgorithm
import fi.refineid.android.core.P384EcdsaSignature
import java.math.BigInteger
import java.security.AlgorithmParameters
import java.security.GeneralSecurityException
import java.security.KeyFactory
import java.security.PublicKey
import java.security.interfaces.ECPublicKey
import java.security.interfaces.RSAPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.X509EncodedKeySpec

// WebAuthn values for the card's single authentication key. Everything in this
// file is free of Android framework types so the JVM tests can drive it with
// synthetic keys and byte sequences.

/** Domain separation for the derived credential identifier. */
internal const val PASSKEY_CREDENTIAL_ID_LABEL = "RefineID card passkey v1"

/** SHA-256 of the domain label, the card key and the relying party identifier. */
internal const val PASSKEY_CREDENTIAL_ID_LENGTH_BYTES = 32

/** One SHA-256 digest: the credential identifier and the client data hash are both this long. */
internal const val PASSKEY_HASH_LENGTH_BYTES = 32

/** Authenticator data prefixes: relying party hash, flags, signature counter. */
internal const val PASSKEY_RP_ID_HASH_LENGTH_BYTES = 32
internal const val PASSKEY_FLAGS_LENGTH_BYTES = 1
internal const val PASSKEY_SIGNATURE_COUNTER_LENGTH_BYTES = 4

/** Authenticator data flag bits (WebAuthn Level 3, section 6.1). */
internal const val PASSKEY_FLAG_USER_PRESENT = 0x01
internal const val PASSKEY_FLAG_USER_VERIFIED = 0x04
internal const val PASSKEY_FLAG_ATTESTED_CREDENTIAL_DATA = 0x40

/** Attested credential data: AAGUID, a two-byte length, the identifier, the COSE key. */
internal const val PASSKEY_AAGUID_LENGTH_BYTES = 16
internal const val PASSKEY_CREDENTIAL_ID_LENGTH_FIELD_BYTES = 2

/** The card keeps no per-credential counter, so every assertion reports zero. */
internal const val PASSKEY_SIGNATURE_COUNTER = 0L

/** COSE algorithm identifiers (IANA COSE Algorithms registry). */
internal const val COSE_ALGORITHM_RS256 = -257
internal const val COSE_ALGORITHM_ES384 = -35

/** COSE key common parameters and key types. */
internal const val COSE_KEY_TYPE_LABEL = 1
internal const val COSE_ALGORITHM_LABEL = 3
internal const val COSE_CURVE_LABEL = -1
internal const val COSE_X_COORDINATE_LABEL = -2
internal const val COSE_Y_COORDINATE_LABEL = -3
internal const val COSE_RSA_MODULUS_LABEL = -1
internal const val COSE_RSA_EXPONENT_LABEL = -2
internal const val COSE_KEY_TYPE_RSA = 3
internal const val COSE_KEY_TYPE_EC2 = 2
internal const val COSE_CURVE_P384 = 2

/** CBOR major types and additional-information encodings this encoder emits. */
internal const val CBOR_MAJOR_UNSIGNED = 0
internal const val CBOR_MAJOR_NEGATIVE = 1
internal const val CBOR_MAJOR_BYTE_STRING = 2
internal const val CBOR_MAJOR_TEXT_STRING = 3
internal const val CBOR_MAJOR_ARRAY = 4
internal const val CBOR_MAJOR_MAP = 5
internal const val CBOR_ADDITIONAL_ONE_BYTE = 24
internal const val CBOR_ADDITIONAL_TWO_BYTES = 25
internal const val CBOR_ADDITIONAL_FOUR_BYTES = 26
internal const val CBOR_ADDITIONAL_EIGHT_BYTES = 27
internal const val CBOR_ONE_BYTE_LIMIT = 24L
internal const val CBOR_TWO_BYTE_LIMIT = 0x100L
internal const val CBOR_FOUR_BYTE_LIMIT = 0x1_0000L
internal const val CBOR_EIGHT_BYTE_LIMIT = 0x1_0000_0000L
internal const val CBOR_BITS_PER_BYTE = 8

/** RSA 3072 and P-384 coordinates, the two profiles the card can present. */
internal const val PASSKEY_RSA_3072_MODULUS_LENGTH_BYTES = 384
internal const val PASSKEY_P384_COORDINATE_LENGTH_BYTES = 48

/** The card's P-384 signature, two coordinates wide, as the card hands it over. */
internal const val PASSKEY_ES384_SIGNATURE_LENGTH_BYTES = PASSKEY_P384_COORDINATE_LENGTH_BYTES * 2

/** A relying party identifier as Credential Manager supplied it. */
internal class RelyingPartyId private constructor(
    val value: String,
) {
    override fun equals(other: Any?): Boolean = other is RelyingPartyId && other.value == value

    override fun hashCode(): Int = value.hashCode()

    override fun toString(): String = "RelyingPartyId"

    companion object {
        private const val MAXIMUM_LENGTH = 253
        private const val SEPARATOR = '.'

        /** Accepts a dotted, lower-case domain name and nothing else. */
        fun of(raw: String): RelyingPartyId? {
            if (raw.isEmpty() || raw.length > MAXIMUM_LENGTH) {
                return null
            }
            if (raw.any { character -> !character.isDomainCharacter() }) {
                return null
            }
            if (raw.split(SEPARATOR).any { label -> label.isEmpty() }) {
                return null
            }
            return RelyingPartyId(raw)
        }

        private fun Char.isDomainCharacter(): Boolean =
            this in 'a'..'z' || this in '0'..'9' || this == '-' || this == SEPARATOR
    }
}

/** The SHA-256 of the client data the platform assembled, as the relying party bound it. */
internal class ClientDataHash private constructor(
    private val ownedBytes: ByteArray,
) {
    val length: Int
        get() = ownedBytes.size

    fun copyBytes(): ByteArray = ownedBytes.copyOf()

    override fun toString(): String = "ClientDataHash(length=$length)"

    companion object {
        fun of(bytes: ByteArray): ClientDataHash? {
            if (bytes.size != PASSKEY_HASH_LENGTH_BYTES) {
                return null
            }
            return ClientDataHash(bytes.copyOf())
        }
    }
}

/** The SubjectPublicKeyInfo of the card's authentication certificate. */
internal class CardPublicKeySpki private constructor(
    private val ownedBytes: ByteArray,
) {
    fun copyBytes(): ByteArray = ownedBytes.copyOf()

    override fun toString(): String = "CardPublicKeySpki(length=${ownedBytes.size})"

    companion object {
        fun of(bytes: ByteArray): CardPublicKeySpki? {
            if (bytes.isEmpty()) {
                return null
            }
            return CardPublicKeySpki(bytes.copyOf())
        }
    }
}

/** The two COSE algorithms the card's key profiles can satisfy. */
internal enum class PasskeyAlgorithm(
    val coseId: Int,
    val signing: AuthenticationSigningAlgorithm,
) {
    RS256(
        coseId = COSE_ALGORITHM_RS256,
        signing = AuthenticationSigningAlgorithm.RSA_PKCS1_SHA256,
    ),
    ES384(
        coseId = COSE_ALGORITHM_ES384,
        signing = AuthenticationSigningAlgorithm.ECDSA_P384_SHA384,
    ),
    ;

    companion object {
        fun forCoseId(coseId: Int): PasskeyAlgorithm? = entries.firstOrNull { it.coseId == coseId }
    }

    /** The card's signature as WebAuthn carries it: DER for ECDSA, the card's own bytes for RSA. */
    fun encodeSignature(raw: ByteArray): ByteArray =
        when (this) {
            ES384 -> P384EcdsaSignature.toDer(raw)
            RS256 -> raw.copyOf()
        }

    /** Whether [length] is the raw signature size this algorithm's key profile produces. */
    fun acceptsSignatureLength(length: Int): Boolean =
        when (this) {
            ES384 -> length == PASSKEY_ES384_SIGNATURE_LENGTH_BYTES
            RS256 -> length == PASSKEY_RSA_3072_MODULUS_LENGTH_BYTES
        }
}

/** The public half of the card's authentication key, in COSE form. */
internal sealed class PasskeyCosePublicKey {
    abstract val algorithm: PasskeyAlgorithm

    abstract fun encode(): ByteArray

    abstract fun matches(publicKey: PublicKey): Boolean

    internal class Rsa(
        private val modulus: ByteArray,
        private val exponent: ByteArray,
    ) : PasskeyCosePublicKey() {
        override val algorithm: PasskeyAlgorithm
            get() = PasskeyAlgorithm.RS256

        override fun encode(): ByteArray =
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

        override fun matches(publicKey: PublicKey): Boolean =
            publicKey is RSAPublicKey &&
                publicKey.modulus.toUnsignedBytes().contentEquals(modulus) &&
                publicKey.publicExponent.toUnsignedBytes().contentEquals(exponent)

        companion object {
            private const val HIGH_BIT_MASK = 0x80

            fun of(key: RSAPublicKey): Rsa? {
                val modulus = key.modulus.toUnsignedBytes()
                val exponent = key.publicExponent.toUnsignedBytes()
                // The profile is a 3072-bit modulus. A shorter key that still occupies
                // the same width is not one the card holds.
                if (modulus.size != PASSKEY_RSA_3072_MODULUS_LENGTH_BYTES ||
                    (modulus.first().toInt() and HIGH_BIT_MASK) == 0 ||
                    exponent.isEmpty()
                ) {
                    return null
                }
                return Rsa(modulus, exponent)
            }
        }
    }

    internal class Ec(
        private val x: ByteArray,
        private val y: ByteArray,
    ) : PasskeyCosePublicKey() {
        override val algorithm: PasskeyAlgorithm
            get() = PasskeyAlgorithm.ES384

        override fun encode(): ByteArray =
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

        override fun matches(publicKey: PublicKey): Boolean {
            if (publicKey !is ECPublicKey) {
                return false
            }
            val point = publicKey.w
            return point.affineX.matchesCoordinate(x) && point.affineY.matchesCoordinate(y)
        }

        companion object {
            private const val CURVE_KEY_ALGORITHM = "EC"
            private const val P384_CURVE_NAME = "secp384r1"

            /** The named curve the card's P-384 key is on, or null when this runtime does not name it. */
            private val P384_PARAMETERS: ECParameterSpec? by lazy {
                try {
                    val parameters = AlgorithmParameters.getInstance(CURVE_KEY_ALGORITHM)
                    parameters.init(ECGenParameterSpec(P384_CURVE_NAME))
                    parameters.getParameterSpec(ECParameterSpec::class.java)
                } catch (_: GeneralSecurityException) {
                    null
                }
            }

            fun of(key: ECPublicKey): Ec? {
                // Padding to the coordinate width would otherwise make another curve of
                // the same size look like P-384, so the curve itself has to be the profile.
                val profile = P384_PARAMETERS ?: return null
                if (key.params.curve != profile.curve ||
                    key.params.order != profile.order ||
                    key.params.generator != profile.generator ||
                    key.params.cofactor != profile.cofactor
                ) {
                    return null
                }
                val x = key.w.affineX.toFixedUnsignedBytes(PASSKEY_P384_COORDINATE_LENGTH_BYTES) ?: return null
                val y = key.w.affineY.toFixedUnsignedBytes(PASSKEY_P384_COORDINATE_LENGTH_BYTES) ?: return null
                return Ec(x, y)
            }
        }
    }

    companion object {
        /** The COSE key of a card certificate, or null when its key profile is not offered. */
        private const val RSA_ALGORITHM = "RSA"
        private const val EC_ALGORITHM = "EC"

        fun fromSpki(spki: CardPublicKeySpki): PasskeyCosePublicKey? {
            val raw = spki.copyBytes()
            return try {
                parse(raw, RSA_ALGORITHM) ?: parse(raw, EC_ALGORITHM)
            } finally {
                raw.fill(0)
            }
        }

        private fun parse(
            spki: ByteArray,
            algorithm: String,
        ): PasskeyCosePublicKey? =
            try {
                when (val key = KeyFactory.getInstance(algorithm).generatePublic(X509EncodedKeySpec(spki))) {
                    is RSAPublicKey -> Rsa.of(key)
                    is ECPublicKey -> Ec.of(key)
                    else -> null
                }
            } catch (_: java.security.GeneralSecurityException) {
                // Bytes that do not parse as this key profile are not a key the card holds.
                null
            }
    }
}

/** BigInteger keeps a sign byte that COSE integers do not carry. */
private fun BigInteger.toUnsignedBytes(): ByteArray {
    val bytes = toByteArray()
    val leadingZeroes = bytes.takeWhile { it == 0.toByte() }.size
    return bytes.copyOfRange(leadingZeroes, bytes.size)
}

/**
 * Unsigned bytes left-padded to [width]: a P-384 coordinate is a fixed-width
 * field, so a value with leading zero bytes keeps its length instead of
 * losing them and ceasing to be a key.
 */
private fun BigInteger.toFixedUnsignedBytes(width: Int): ByteArray? {
    val bytes = toUnsignedBytes()
    if (bytes.size > width) {
        return null
    }
    val padded = ByteArray(width)
    bytes.copyInto(padded, destinationOffset = width - bytes.size)
    return padded
}

/** Whether this coordinate is the one in [coordinate], which is a fixed-width field. */
private fun BigInteger.matchesCoordinate(coordinate: ByteArray): Boolean =
    toFixedUnsignedBytes(coordinate.size)?.contentEquals(coordinate) == true

/** Minimal deterministic CBOR encoder for the structures WebAuthn needs here. */
internal sealed interface Cbor {
    class Unsigned(
        val value: Long,
    ) : Cbor

    class Negative(
        val value: Long,
    ) : Cbor

    class Bytes(
        val value: ByteArray,
    ) : Cbor

    class Text(
        val value: String,
    ) : Cbor

    class Array(
        val items: List<Cbor>,
    ) : Cbor

    class Map(
        val entries: List<Pair<Cbor, Cbor>>,
    ) : Cbor

    companion object {
        fun encode(value: Cbor): ByteArray {
            val output = java.io.ByteArrayOutputStream()
            write(value, output)
            return output.toByteArray()
        }

        private fun write(
            value: Cbor,
            output: java.io.ByteArrayOutputStream,
        ) {
            when (value) {
                is Unsigned -> {
                    writeHead(CBOR_MAJOR_UNSIGNED, value.value, output)
                }

                // CBOR carries -1 - n, so the encoded argument is the magnitude minus one.
                is Negative -> {
                    writeHead(CBOR_MAJOR_NEGATIVE, -value.value - 1, output)
                }

                is Bytes -> {
                    writeHead(CBOR_MAJOR_BYTE_STRING, value.value.size.toLong(), output)
                    output.write(value.value)
                }

                is Text -> {
                    val encoded = value.value.toByteArray(Charsets.UTF_8)
                    writeHead(CBOR_MAJOR_TEXT_STRING, encoded.size.toLong(), output)
                    output.write(encoded)
                }

                is Array -> {
                    writeHead(CBOR_MAJOR_ARRAY, value.items.size.toLong(), output)
                    value.items.forEach { item -> write(item, output) }
                }

                is Map -> {
                    writeHead(CBOR_MAJOR_MAP, value.entries.size.toLong(), output)
                    value.entries.forEach { (key, entryValue) ->
                        write(key, output)
                        write(entryValue, output)
                    }
                }
            }
        }

        private fun writeHead(
            major: Int,
            argument: Long,
            output: java.io.ByteArrayOutputStream,
        ) {
            require(argument >= 0) { "CBOR argument is non-negative" }
            val majorBits = major shl (CBOR_BITS_PER_BYTE - CBOR_MAJOR_BIT_COUNT)
            when {
                argument < CBOR_ONE_BYTE_LIMIT -> {
                    output.write(majorBits or argument.toInt())
                }

                argument < CBOR_TWO_BYTE_LIMIT -> {
                    output.write(majorBits or CBOR_ADDITIONAL_ONE_BYTE)
                    output.write(argument.toInt())
                }

                argument < CBOR_FOUR_BYTE_LIMIT -> {
                    output.write(majorBits or CBOR_ADDITIONAL_TWO_BYTES)
                    writeBigEndian(argument, CBOR_TWO_BYTES_WIDTH, output)
                }

                argument < CBOR_EIGHT_BYTE_LIMIT -> {
                    output.write(majorBits or CBOR_ADDITIONAL_FOUR_BYTES)
                    writeBigEndian(argument, CBOR_FOUR_BYTES_WIDTH, output)
                }

                else -> {
                    output.write(majorBits or CBOR_ADDITIONAL_EIGHT_BYTES)
                    writeBigEndian(argument, CBOR_EIGHT_BYTES_WIDTH, output)
                }
            }
        }

        private fun writeBigEndian(
            value: Long,
            width: Int,
            output: java.io.ByteArrayOutputStream,
        ) {
            for (shift in (width - 1) * CBOR_BITS_PER_BYTE downTo 0 step CBOR_BITS_PER_BYTE) {
                output.write(((value ushr shift) and BYTE_MASK).toInt())
            }
        }

        private const val CBOR_MAJOR_BIT_COUNT = 3
        private const val CBOR_TWO_BYTES_WIDTH = 2
        private const val CBOR_FOUR_BYTES_WIDTH = 4
        private const val CBOR_EIGHT_BYTES_WIDTH = 8
        private const val BYTE_MASK = 0xFFL
    }
}

/** Attestation statement format names. */
internal const val PASSKEY_ATTESTATION_FORMAT_NONE = "none"

/** Builds the WebAuthn byte structures the card's key can produce. */
internal object PasskeyProtocol {
    private const val SHA_256 = "SHA-256"
    private const val ATTESTATION_FORMAT_KEY = "fmt"
    private const val ATTESTATION_STATEMENT_KEY = "attStmt"
    private const val AUTHENTICATOR_DATA_KEY = "authData"

    /** `SHA-256(label || cardSpki || rpId)`, which is the same on every phone. */
    fun credentialId(
        spki: CardPublicKeySpki,
        relyingPartyId: RelyingPartyId,
    ): ByteArray {
        val digest = java.security.MessageDigest.getInstance(SHA_256)
        digest.update(PASSKEY_CREDENTIAL_ID_LABEL.toByteArray(Charsets.UTF_8))
        val raw = spki.copyBytes()
        try {
            digest.update(raw)
        } finally {
            raw.fill(0)
        }
        digest.update(relyingPartyId.value.toByteArray(Charsets.UTF_8))
        return digest.digest()
    }

    /** `SHA-256(rpId)`, the relying party binding of every authenticator data value. */
    fun relyingPartyIdHash(relyingPartyId: RelyingPartyId): ByteArray =
        java.security.MessageDigest
            .getInstance(SHA_256)
            .digest(relyingPartyId.value.toByteArray(Charsets.UTF_8))

    /**
     * Registration authenticator data: the presence and verification flags are set
     * only because the card verified PIN 1 and the holder presented it.
     */
    fun attestedAuthenticatorData(
        relyingPartyId: RelyingPartyId,
        credentialId: ByteArray,
        coseKey: PasskeyCosePublicKey,
    ): ByteArray {
        require(credentialId.size <= MAXIMUM_CREDENTIAL_ID_LENGTH) { "credential identifier is too long" }
        val key = coseKey.encode()
        val output =
            java.io.ByteArrayOutputStream(
                PASSKEY_RP_ID_HASH_LENGTH_BYTES +
                    PASSKEY_FLAGS_LENGTH_BYTES +
                    PASSKEY_SIGNATURE_COUNTER_LENGTH_BYTES +
                    PASSKEY_AAGUID_LENGTH_BYTES +
                    PASSKEY_CREDENTIAL_ID_LENGTH_FIELD_BYTES +
                    credentialId.size +
                    key.size,
            )
        output.write(relyingPartyIdHash(relyingPartyId))
        output.write(PASSKEY_FLAG_USER_PRESENT or PASSKEY_FLAG_USER_VERIFIED or PASSKEY_FLAG_ATTESTED_CREDENTIAL_DATA)
        writeSignatureCounter(output)
        repeat(PASSKEY_AAGUID_LENGTH_BYTES) { output.write(0) }
        output.write((credentialId.size ushr Byte.SIZE_BITS) and BYTE_MASK)
        output.write(credentialId.size and BYTE_MASK)
        output.write(credentialId)
        output.write(key)
        key.fill(0)
        return output.toByteArray()
    }

    /** Assertion authenticator data: the same flags, no attested credential data. */
    fun assertionAuthenticatorData(relyingPartyId: RelyingPartyId): ByteArray {
        val output =
            java.io.ByteArrayOutputStream(
                PASSKEY_RP_ID_HASH_LENGTH_BYTES +
                    PASSKEY_FLAGS_LENGTH_BYTES +
                    PASSKEY_SIGNATURE_COUNTER_LENGTH_BYTES,
            )
        output.write(relyingPartyIdHash(relyingPartyId))
        output.write(PASSKEY_FLAG_USER_PRESENT or PASSKEY_FLAG_USER_VERIFIED)
        writeSignatureCounter(output)
        return output.toByteArray()
    }

    /** The `none` attestation object, because a card certificate is not an attestation one. */
    fun noneAttestationObject(authenticatorData: ByteArray): ByteArray =
        Cbor.encode(
            Cbor.Map(
                listOf(
                    Cbor.Text(ATTESTATION_FORMAT_KEY) to Cbor.Text(PASSKEY_ATTESTATION_FORMAT_NONE),
                    Cbor.Text(ATTESTATION_STATEMENT_KEY) to Cbor.Map(emptyList()),
                    Cbor.Text(AUTHENTICATOR_DATA_KEY) to Cbor.Bytes(authenticatorData),
                ),
            ),
        )

    /** What the card signs: `authenticatorData || clientDataHash`. */
    fun signatureMessage(
        authenticatorData: ByteArray,
        clientDataHash: ClientDataHash,
    ): ByteArray {
        val hash = clientDataHash.copyBytes()
        return try {
            authenticatorData.copyOf(authenticatorData.size + hash.size).also { message ->
                hash.copyInto(message, destinationOffset = authenticatorData.size)
            }
        } finally {
            hash.fill(0)
        }
    }

    private fun writeSignatureCounter(output: java.io.ByteArrayOutputStream) {
        for (shift in (PASSKEY_SIGNATURE_COUNTER_LENGTH_BYTES - 1) * Byte.SIZE_BITS downTo 0 step Byte.SIZE_BITS) {
            output.write(((PASSKEY_SIGNATURE_COUNTER ushr shift) and BYTE_MASK_LONG).toInt())
        }
    }

    /** Two bytes in length fields hold the identifier sizes WebAuthn allows. */
    private const val MAXIMUM_CREDENTIAL_ID_LENGTH = 0xFFFF
    private const val BYTE_MASK = 0xFF
    private const val BYTE_MASK_LONG = 0xFFL
}
