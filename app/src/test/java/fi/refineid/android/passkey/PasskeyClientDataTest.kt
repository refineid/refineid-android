// Copyright 2026 Petri Koistinen. Licensed under the Apache License, Version 2.0.
package fi.refineid.android.passkey

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import java.security.MessageDigest

class PasskeyClientDataTest {
    @Test
    fun `client data that hashes to the platform's hash is returned verbatim`() {
        val expected = clientData(SERIALIZED)
        val clientData =
            PasskeyClientData.of(
                requestJson(ALGORITHM_ES256),
                ORIGIN,
                PACKAGE,
                expected,
                PasskeyClientData.Kind.CREATE,
            )
        assertEquals(SERIALIZED, clientData?.serialized())
    }

    @Test
    fun `client data naming the package before cross-origin is matched too`() {
        val serialized =
            "{\"type\":\"webauthn.create\",\"challenge\":\"$CHALLENGE\",\"origin\":\"$ORIGIN\"," +
                "\"androidPackageName\":\"$PACKAGE\",\"crossOrigin\":false}"
        val clientData =
            PasskeyClientData.of(
                requestJson(ALGORITHM_ES256),
                ORIGIN,
                PACKAGE,
                clientData(serialized),
                PasskeyClientData.Kind.CREATE,
            )
        assertEquals(serialized, clientData?.serialized())
    }

    @Test
    fun `a hash the platform took over no serialization this provider builds is refused`() {
        val clientData =
            PasskeyClientData.of(
                requestJson(ALGORITHM_ES256),
                ORIGIN,
                PACKAGE,
                clientData("{\"type\":\"webauthn.get\"}"),
                PasskeyClientData.Kind.CREATE,
            )
        assertNull(clientData)
    }

    @Test
    fun `a challenge that would break the client data is refused`() {
        val request =
            "{\"challenge\":\"a\\\"b\",\"user\":{\"id\":\"" + USER +
                "\"},\"pubKeyCredParams\":[{\"type\":\"public-key\",\"alg\":" + ALGORITHM_ES256 + "}]}"
        val clientData =
            PasskeyClientData.of(
                request,
                ORIGIN,
                PACKAGE,
                clientData(SERIALIZED),
                PasskeyClientData.Kind.CREATE,
            )
        assertNull(clientData)
    }

    @Test
    fun `client data carrying Chromium's extra member is matched`() {
        val serialized =
            "{\"type\":\"webauthn.create\",\"challenge\":\"$CHALLENGE\",\"origin\":\"$ORIGIN\"" +
                PasskeyClientData.CHROMIUM_EXTRA_KEYS_MEMBER + "}"
        val clientData =
            PasskeyClientData.of(
                requestJson(ALGORITHM_ES256),
                ORIGIN,
                null,
                clientData(serialized),
                PasskeyClientData.Kind.CREATE,
            )
        assertEquals(serialized, clientData?.serialized())
    }

    @Test
    fun `a request without a challenge is refused`() {
        val clientData =
            PasskeyClientData.of(
                "{}",
                ORIGIN,
                PACKAGE,
                clientData(SERIALIZED),
                PasskeyClientData.Kind.CREATE,
            )
        assertNull(clientData)
    }

    private fun clientData(serialized: String): ClientDataHash =
        ClientDataHash.of(MessageDigest.getInstance("SHA-256").digest(serialized.toByteArray()))!!

    private fun requestJson(algorithm: Int): String =
        "{\"challenge\":\"" + CHALLENGE + "\",\"user\":{\"id\":\"" + USER +
            "\"},\"pubKeyCredParams\":[{\"type\":\"public-key\",\"alg\":" + algorithm + "}]}"

    private companion object {
        private const val CHALLENGE = "challenge"
        private const val USER = "user"
        private const val ORIGIN = "https://example.test"
        private const val PACKAGE = "fi.refineid.android"
        private const val ALGORITHM_ES256 = -7
        private const val SERIALIZED =
            "{\"type\":\"webauthn.create\",\"challenge\":\"$CHALLENGE\",\"origin\":\"$ORIGIN\"," +
                "\"crossOrigin\":false,\"androidPackageName\":\"$PACKAGE\"}"
    }
}
