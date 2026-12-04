// Copyright 2026 Petri Koistinen. Licensed under the Apache License, Version 2.0.

package fi.refineid.android.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import javax.security.auth.x500.X500Principal

class CertificateHolderNameTest {
    @Test
    fun anOrganisationCardNamesTheOrganisationAfterTheHolder() {
        val subject = X500Principal(ORGANISATION_SUBJECT)

        assertEquals("Juutilainen Denis, Testiorganisaatio Oy", CertificateHolderName.lineFromSubject(subject))
        assertEquals("Juutilainen Denis", CertificateHolderName.nameFromSubject(subject))
        assertEquals("Testiorganisaatio Oy", CertificateHolderName.organizationName(subject))
    }

    @Test
    fun aCitizenCardShowsTheHolderAlone() {
        val subject = X500Principal(CITIZEN_SUBJECT)

        assertEquals("MEIKALAINEN MATTI", CertificateHolderName.lineFromSubject(subject))
        assertNull(CertificateHolderName.organizationName(subject))
    }

    @Test
    fun theOrganisationIsShownVerbatimWithItsComma() {
        val subject = X500Principal("O=Testi\\, Esimerkki Oy,CN=Juutilainen Denis 99905322A")

        assertEquals("Juutilainen Denis, Testi, Esimerkki Oy", CertificateHolderName.lineFromSubject(subject))
    }

    @Test
    fun anEmptyOrganisationIsNotShown() {
        val subject = X500Principal("O=,CN=Juutilainen Denis 99905322A")

        assertEquals("Juutilainen Denis", CertificateHolderName.lineFromSubject(subject))
    }

    @Test
    fun anEstonianCardUnescapesCommaSeparatedCommonNameAndStripsPersonalCode() {
        val subject = X500Principal(ESTONIAN_SUBJECT)

        assertEquals("TAMM MARI ANNA", CertificateHolderName.nameFromSubject(subject))
        assertEquals("TAMM MARI ANNA", CertificateHolderName.lineFromSubject(subject))
        val cn = requireNotNull(CertificateHolderName.commonName(subject))
        assertEquals("TAMM,MARI ANNA,48001010001", cn)
        assertEquals("48001010001", CertificateHolderName.trailingIdentifier(cn))
        assertNull(CertificateHolderName.organizationName(subject))
    }

    private companion object {
        const val ORGANISATION_SUBJECT =
            "C=FI,O=Testiorganisaatio Oy,2.5.4.5=99905322A,2.5.4.42=Denis,2.5.4.4=Juutilainen," +
                "CN=Juutilainen Denis 99905322A"
        const val CITIZEN_SUBJECT =
            "C=FI,2.5.4.5=12345678A,2.5.4.42=MATTI,2.5.4.4=MEIKALAINEN,CN=MEIKALAINEN MATTI 12345678A"
        const val ESTONIAN_SUBJECT =
            "C=EE,2.5.4.5=PNOEE-48001010001,2.5.4.42=MARI ANNA,2.5.4.4=TAMM," +
                "CN=TAMM\\,MARI ANNA\\,48001010001"
    }
}
