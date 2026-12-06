// Copyright 2026 Petri Koistinen. Licensed under the Apache License, Version 2.0.

package fi.refineid.android.rapp

import uniffi.refineid_rapp.RappCardReader
import uniffi.refineid_rapp.RappCloseReason
import uniffi.refineid_rapp.RappOperationBridge
import uniffi.refineid_rapp.RappPairRecord
import uniffi.refineid_rapp.RappSessionBridge
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.IOException
import java.net.Socket
import java.security.SecureRandom

/** One scripted custodian connection over loopback for requester tests. */
internal class RappLoopbackPeer(
    private val socket: Socket,
    private val custodian: RappPairRecord,
    private val custodianVault: RappMemoryVault,
    private val certificate: RappCertificate,
) : AutoCloseable {
    private companion object {
        const val NANOS_PER_MILLI = 1_000_000L
        const val LIFETIME_MS = 120_000UL
        val READY_NONCE_BYTES =
            uniffi.refineid_rapp
                .rappRandomByteCounts()
                .sessionReadyNonce
                .toInt()

        fun monotonicMs(): ULong = (System.nanoTime() / NANOS_PER_MILLI).toULong()
    }

    private val input = DataInputStream(socket.getInputStream())
    private val output = DataOutputStream(socket.getOutputStream())
    private var session: RappSessionBridge? = null
    var operation: RappOperationBridge? = null
        private set

    fun readFrame(): ByteArray = StreamRelayFraming.read(input)

    fun writeFrame(frame: ByteArray) {
        output.write(checkNotNull(StreamRelayFraming.encode(frame)))
        output.flush()
    }

    /** The routing preamble, `Noise_KK`, `session.ready` and this device's `session.hello`. */
    fun establish(): RappDisplayName {
        readFrame()
        val opened =
            RappSessionBridge.beginProxy(custodian, custodianVault, RappTestOffers.STREAM_PROFILE)
        session = opened
        opened.readHandshakeFrame(readFrame())
        writeFrame(opened.writeHandshakeFrame())
        opened.enterAuthentication()
        val nonce = ByteArray(READY_NONCE_BYTES).also(SecureRandom()::nextBytes)
        writeFrame(opened.sendReady(nonce, RappTestOffers.PHONE_NAME))
        opened.enterEstablished()
        val bridge = RappOperationBridge.beginProxy(opened, LIFETIME_MS, monotonicMs())
        operation = bridge
        val named = receiveProtocolOutcome(bridge)
        check(named is RappBridgeOutcome.PeerNamed)
        return named.name
    }

    /**
     * Reads frames until one yields a protocol outcome other than a
     * liveness reply or a frame ignored while closing. Under CPU load the
     * requester's liveness job can send a ping after 5 s of silence;
     * answering it here prevents the scripted peer from mistaking a ping
     * for the next expected message.
     */
    fun receiveProtocolOutcome(bridge: RappOperationBridge): RappBridgeOutcome {
        while (true) {
            val outcome = RappBridgeOutcome.from(bridge.receiveFrame(readFrame(), monotonicMs()))
            when {
                outcome is RappBridgeOutcome.Send && outcome.close == null -> writeFrame(outcome.frame)
                outcome is RappBridgeOutcome.Idle -> Unit
                else -> return outcome
            }
        }
    }

    /** Reports the card present on the established session. */
    fun reportCardPresent() {
        val bridge = checkNotNull(operation)
        val reported =
            RappBridgeOutcome.from(
                bridge.reportCardStatus(certificate.toWire(), RappCardReader.ABSENT),
            ) as RappBridgeOutcome.Send
        writeFrame(reported.frame)
    }

    /** Answers one authentication-certificate read on the established session. */
    fun answerCertificateRead() {
        val bridge = checkNotNull(operation)
        val admitted = receiveProtocolOutcome(bridge) as RappBridgeOutcome.Admitted
        val read =
            RappBridgeOutcome.from(bridge.prerequisitesComplete(admitted.operationId.toWire(), monotonicMs()))
                as RappBridgeOutcome.ExecuteRead
        check(read.request == RappRequest.ReadAuthenticationCertificate)
        val completed =
            RappBridgeOutcome.from(
                bridge.completeCertificate(admitted.operationId.toWire(), certificate.toWire()),
            ) as RappBridgeOutcome.Send
        writeFrame(completed.frame)
    }

    /** Closes with [reason] and waits for the peer's echo. */
    fun closeWith(reason: RappCloseReason) {
        val bridge = checkNotNull(operation)
        val closing = RappBridgeOutcome.from(bridge.closeWithReason(reason)) as RappBridgeOutcome.Send
        writeFrame(closing.frame)
        val acknowledged = receiveProtocolOutcome(bridge)
        check(acknowledged is RappBridgeOutcome.CloseAcknowledged)
    }

    /** Reads this device's close and echoes it; returns the reason it carried. */
    fun echoClose(): RappCloseReason {
        val bridge = checkNotNull(operation)
        val echoed = receiveProtocolOutcome(bridge) as RappBridgeOutcome.Send
        val echo = echoed.close as RappSentClose.Echo
        writeFrame(echoed.frame)
        return echo.reason
    }

    /**
     * The custodian side of one revocation delivery: the handshake, its
     * `session.ready`, then the forgotten pairing's close as the first
     * message, which it echoes (section 4.6 item 2).
     */
    fun echoRevocationClose() {
        readFrame()
        val opened =
            RappSessionBridge.beginProxy(custodian, custodianVault, RappTestOffers.STREAM_PROFILE)
        session = opened
        opened.readHandshakeFrame(readFrame())
        writeFrame(opened.writeHandshakeFrame())
        opened.enterAuthentication()
        val nonce = ByteArray(READY_NONCE_BYTES).also(SecureRandom()::nextBytes)
        writeFrame(opened.sendReady(nonce, RappTestOffers.PHONE_NAME))
        opened.enterEstablished()
        val bridge = RappOperationBridge.beginProxy(opened, LIFETIME_MS, monotonicMs())
        operation = bridge
        val noticed = receiveProtocolOutcome(bridge) as RappBridgeOutcome.Send
        val echo = noticed.close as RappSentClose.Echo
        check(echo.reason == RappCloseReason.PAIRING_REVOKED)
        writeFrame(noticed.frame)
    }

    override fun close() {
        try {
            operation?.close()
        } catch (_: Exception) {
        }
        try {
            session?.close()
        } catch (_: Exception) {
        }
        try {
            socket.close()
        } catch (_: IOException) {
        }
    }
}
