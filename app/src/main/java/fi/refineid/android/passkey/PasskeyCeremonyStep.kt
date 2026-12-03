// Copyright 2026 Petri Koistinen. Licensed under the Apache License, Version 2.0.
package fi.refineid.android.passkey

/** One step of a passkey ceremony, named in the debug trace so a refusal says where it happened. */
internal enum class PasskeyCeremonyStep(
    val isFailure: Boolean,
) {
    ORIGIN_REFUSED(true),
    OPTIONS_REFUSED(true),
    CARD_UNAVAILABLE(true),
    PIN_REJECTED(true),
    PIN_LOCKED(true),
    CARD_READ_FAILED(true),
    CERTIFICATE_UNAVAILABLE(true),
    CREDENTIAL_REFUSED(true),
    SIGNATURE_REFUSED(true),
    ALGORITHM_UNSUPPORTED(true),
    RESPONSE_REFUSED(true),
    RESPONSE_BUILT(false),
}
