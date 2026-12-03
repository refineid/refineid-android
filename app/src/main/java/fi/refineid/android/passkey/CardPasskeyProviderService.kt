// Copyright 2026 Petri Koistinen. Licensed under the Apache License, Version 2.0.
package fi.refineid.android.passkey

import android.app.PendingIntent
import android.content.Intent
import android.os.Build
import android.os.CancellationSignal
import android.os.OutcomeReceiver
import androidx.annotation.RequiresApi
import androidx.credentials.PublicKeyCredential
import androidx.credentials.exceptions.ClearCredentialException
import androidx.credentials.exceptions.CreateCredentialException
import androidx.credentials.exceptions.GetCredentialException
import androidx.credentials.provider.BeginCreateCredentialRequest
import androidx.credentials.provider.BeginCreateCredentialResponse
import androidx.credentials.provider.BeginGetCredentialRequest
import androidx.credentials.provider.BeginGetCredentialResponse
import androidx.credentials.provider.BeginGetPublicKeyCredentialOption
import androidx.credentials.provider.CreateEntry
import androidx.credentials.provider.CredentialProviderService
import androidx.credentials.provider.ProviderClearCredentialStateRequest
import androidx.credentials.provider.PublicKeyCredentialEntry
import fi.refineid.android.BuildConfig
import fi.refineid.android.R
import fi.refineid.android.diagnostics.AppTrace
import java.util.concurrent.atomic.AtomicInteger

/** What Credential Manager asked of this provider. */
enum class PasskeyRequestKind {
    CREATE,
    GET,
}

/**
 * Answers Credential Manager passkey requests with the holder's card. The
 * provider offers one entry and hands the ceremony to
 * [PasskeyCeremonyActivity]; the card's key is the credential and nothing is
 * stored here but the site's account handle.
 *
 * With the `FEATURE_IDENTYCARD_IDENTITY_AS_PASSKEY` gate off the manifest
 * declares this service disabled; the guard below closes it again for any
 * caller that reaches it anyway, so a gated-off build offers no entry at all.
 */
@RequiresApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
class CardPasskeyProviderService : CredentialProviderService() {
    override fun onBeginCreateCredentialRequest(
        request: BeginCreateCredentialRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<BeginCreateCredentialResponse, CreateCredentialException>,
    ) {
        if (!BuildConfig.FEATURE_IDENTYCARD_IDENTITY_AS_PASSKEY) {
            callback.onResult(BeginCreateCredentialResponse(emptyList()))
            return
        }
        AppTrace.passkeyAsked(PasskeyRequestKind.CREATE)
        val entries =
            if (request.type == PublicKeyCredential.TYPE_PUBLIC_KEY_CREDENTIAL) {
                listOf(
                    CreateEntry
                        .Builder(getString(R.string.app_name), ceremonyIntent(PasskeyRequestKind.CREATE))
                        .build(),
                )
            } else {
                emptyList()
            }
        callback.onResult(BeginCreateCredentialResponse(entries))
    }

    override fun onBeginGetCredentialRequest(
        request: BeginGetCredentialRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<BeginGetCredentialResponse, GetCredentialException>,
    ) {
        if (!BuildConfig.FEATURE_IDENTYCARD_IDENTITY_AS_PASSKEY) {
            callback.onResult(BeginGetCredentialResponse.Builder().build())
            return
        }
        AppTrace.passkeyAsked(PasskeyRequestKind.GET)
        val response = BeginGetCredentialResponse.Builder()
        request.beginGetCredentialOptions.forEach { option ->
            if (option is BeginGetPublicKeyCredentialOption) {
                response.addCredentialEntry(
                    PublicKeyCredentialEntry
                        .Builder(
                            this,
                            getString(R.string.app_name),
                            ceremonyIntent(PasskeyRequestKind.GET),
                            option,
                        ).build(),
                )
            }
        }
        callback.onResult(response.build())
    }

    override fun onClearCredentialStateRequest(
        request: ProviderClearCredentialStateRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<Void?, ClearCredentialException>,
    ) {
        callback.onResult(null)
    }

    /**
     * The ceremony's launch intent. Credential Manager attaches the request to
     * it, so the activity reads the same request the provider saw. The actions
     * keep the two kinds distinct pending intents, because extras do not make
     * them distinct.
     */
    private fun ceremonyIntent(kind: PasskeyRequestKind): PendingIntent {
        val intent =
            Intent(this, PasskeyCeremonyActivity::class.java)
                .setAction(CEREMONY_ACTION_PREFIX + kind.name)
        return PendingIntent.getActivity(
            this,
            ceremonyRequestCodes.incrementAndGet(),
            intent,
            PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
    }

    private companion object {
        const val CEREMONY_ACTION_PREFIX = "fi.refineid.android.PASSKEY_CEREMONY_"

        /**
         * Every ceremony gets its own pending intent, so a later request can never
         * update the extras of one Credential Manager has already sent.
         */
        val ceremonyRequestCodes = AtomicInteger()
    }
}
