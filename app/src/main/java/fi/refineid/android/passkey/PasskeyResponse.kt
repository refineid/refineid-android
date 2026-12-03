// Copyright 2026 Petri Koistinen. Licensed under the Apache License, Version 2.0.
package fi.refineid.android.passkey

import org.json.JSONArray
import org.json.JSONObject
import java.util.Base64

/**
 * The credential JSON a provider returns. `clientDataJSON` is the serialization
 * whose hash the platform supplied and the card signed over.
 */
internal object PasskeyResponse {
    private const val ID_KEY = "id"
    private const val RAW_ID_KEY = "rawId"
    private const val TYPE_KEY = "type"
    private const val PUBLIC_KEY_TYPE = "public-key"
    private const val RESPONSE_KEY = "response"
    private const val CLIENT_DATA_JSON_KEY = "clientDataJSON"
    private const val ATTESTATION_OBJECT_KEY = "attestationObject"
    private const val PUBLIC_KEY_ALGORITHM_KEY = "publicKeyAlgorithm"
    private const val PUBLIC_KEY_KEY = "publicKey"
    private const val AUTHENTICATOR_ATTACHMENT_KEY = "authenticatorAttachment"
    private const val AUTHENTICATOR_DATA_KEY = "authenticatorData"
    private const val SIGNATURE_KEY = "signature"
    private const val USER_HANDLE_KEY = "userHandle"
    private const val CLIENT_EXTENSION_RESULTS_KEY = "clientExtensionResults"
    private const val TRANSPORTS_KEY = "transports"

    /** The attachment the credential has: the card travels with the phone. */
    private const val AUTHENTICATOR_ATTACHMENT_PLATFORM = "platform"

    /** The transport the relying party is told about: the phone's own credential store. */
    private const val TRANSPORT_INTERNAL = "internal"

    /** A `none`-attestation registration response for the derived credential identifier. */
    fun creation(
        credentialId: ByteArray,
        attestationObject: ByteArray,
        authenticatorData: ByteArray,
        publicKeySpki: ByteArray,
        publicKeyAlgorithm: Int,
        serializedClientData: String,
    ): String =
        credential(credentialId)
            .put(AUTHENTICATOR_ATTACHMENT_KEY, AUTHENTICATOR_ATTACHMENT_PLATFORM)
            .put(
                RESPONSE_KEY,
                JSONObject()
                    .put(CLIENT_DATA_JSON_KEY, encodeClientData(serializedClientData))
                    .put(ATTESTATION_OBJECT_KEY, encodeBase64Url(attestationObject))
                    .put(AUTHENTICATOR_DATA_KEY, encodeBase64Url(authenticatorData))
                    .put(PUBLIC_KEY_KEY, encodeBase64Url(publicKeySpki))
                    .put(PUBLIC_KEY_ALGORITHM_KEY, publicKeyAlgorithm)
                    .put(TRANSPORTS_KEY, JSONArray().put(TRANSPORT_INTERNAL)),
            ).toString()

    /** An assertion response; the account handle rides along only when one is stored. */
    fun assertion(
        credentialId: ByteArray,
        authenticatorData: ByteArray,
        signature: ByteArray,
        serializedClientData: String,
        userHandle: ByteArray?,
    ): String {
        val response =
            JSONObject()
                .put(CLIENT_DATA_JSON_KEY, encodeClientData(serializedClientData))
                .put(AUTHENTICATOR_DATA_KEY, encodeBase64Url(authenticatorData))
                .put(SIGNATURE_KEY, encodeBase64Url(signature))
        if (userHandle != null && userHandle.isNotEmpty()) {
            response.put(USER_HANDLE_KEY, encodeBase64Url(userHandle))
        }
        return credential(credentialId)
            .put(AUTHENTICATOR_ATTACHMENT_KEY, AUTHENTICATOR_ATTACHMENT_PLATFORM)
            .put(RESPONSE_KEY, response)
            .toString()
    }

    /** The client data as the response carries it: its bytes, base64url encoded. */
    private fun encodeClientData(serialized: String): String = encodeBase64Url(serialized.toByteArray(Charsets.UTF_8))

    /** Base64url without padding, the encoding every WebAuthn field uses. */
    fun encodeBase64Url(bytes: ByteArray): String = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)

    private fun credential(credentialId: ByteArray): JSONObject =
        JSONObject()
            .put(ID_KEY, encodeBase64Url(credentialId))
            .put(RAW_ID_KEY, encodeBase64Url(credentialId))
            .put(TYPE_KEY, PUBLIC_KEY_TYPE)
            .put(CLIENT_EXTENSION_RESULTS_KEY, JSONObject())
}
