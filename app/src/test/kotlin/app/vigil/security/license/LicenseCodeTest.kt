package app.vigil.security.license

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class LicenseCodeTest {
    @Test fun normalizesWhatPeopleType() {
        assertEquals("VIGIL-ABCD-EFGH-JKLM", LicenseCode.normalize("ShieldLark ABCD-EFGH-JKLM"))
        assertEquals("VIGIL-ABCD-EFGH-JKLM", LicenseCode.normalize("vigil abcd efgh jklm"))
        assertEquals("VIGIL-ABCD-EFGH-JKLM", LicenseCode.normalize("ABCD-EFGH-JKLM"))
        assertEquals("VIGIL-ABCD-EFGH-JKLM", LicenseCode.normalize("Your code: VIGIL-ABCD-EFGH-JKLM. Thanks"))
    }
    @Test fun rejectsLookAlikesAndKeys() {
        assertNull(LicenseCode.normalize("VIGIL-ABC0-EFGH-JKLM"))
        assertNull(LicenseCode.normalize("VIGIL-ABC1-EFGH-JKLM"))
        assertNull(LicenseCode.normalize("VIGIL-ABCD-EFGH"))
        assertNull(LicenseCode.normalize("hello"))
    }
}
