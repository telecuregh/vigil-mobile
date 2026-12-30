package app.vigil.security.vault

import app.vigil.security.vault.VaultImport.Kind
import app.vigil.security.vault.VaultImport.Problem
import app.vigil.security.vault.VaultImport.Source
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** Headers are those each product writes; the sources are listed in the builder's report. */
class VaultImportTest {
    private fun ok(csv: String, keeper: Boolean = false) = VaultImport.parse(csv, keeper) as VaultImport.Parsed
    private fun problem(csv: String) = (VaultImport.parse(csv) as VaultImport.Failed).problem

    @Test fun google() {
        val r = ok("name,url,username,password,note\nexample.com,https://example.com/login,sam,\"a,\"\"b \",hello\nApp,android://QUJD-_=@com.example.app/,sam,x,\n")
        assertEquals(Source.GOOGLE, r.source)
        assertEquals(mapOf("url" to "https://example.com/login", "username" to "sam", "password" to "a,\"b "), r.entries[0].fields)
        assertEquals("hello", r.entries[0].notes)
        assertEquals("com.example.app", r.entries[1].fields["android_package"]); assertNull(r.entries[1].fields["url"])
        assertEquals(emptyList<String>(), r.notCarried)
    }

    @Test fun firefox() {
        val r = ok("\"url\",\"username\",\"password\",\"httpRealm\",\"formActionOrigin\",\"guid\",\"timeCreated\",\"timeLastUsed\",\"timePasswordChanged\"\r\n\"https://www.example.com\",\"sam\",\"p\",,\"https://example.com\",\"{1}\",\"1\",\"2\",\"1700000000000\"")
        assertEquals(Source.FIREFOX, r.source)
        assertEquals("example.com", r.entries.single().title); assertEquals("1700000000000", r.entries.single().fields["pw_changed"])
    }

    @Test fun apple() {
        val r = ok("Title,URL,Username,Password,Notes,OTPAuth\nEx,https://ex.com/,sam,p,\"two\nlines\",otpauth://totp/x?secret=JBSWY3DP\n")
        assertEquals(Source.APPLE, r.source)
        assertEquals("two\nlines", r.entries.single().notes); assertEquals("otpauth://totp/x?secret=JBSWY3DP", r.entries.single().fields["totp_secret"])
    }

    @Test fun onePassword() {
        val r = ok("Title,Url,Username,Password,OTPAuth,Favorite,Archived,Tags,Notes\nEx,https://ex.com,sam,p,,true,false,work,n\n")
        assertEquals(Source.ONEPASSWORD, r.source); assertTrue(r.entries.single().favorite); assertEquals(listOf("Tags"), r.notCarried)
    }

    @Test fun bitwarden() {
        val r = ok("folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n" +
            "Social,1,login,Tw,,\"PIN: 1\",0,\"https://a.com,https://b.com/x,y,androidapp://com.a\",u,p,JBSW\n,,note,Secret,body,,0,,,,\n")
        assertEquals(Source.BITWARDEN, r.source)
        val l = r.entries[0]
        assertEquals("https://a.com", l.fields["url"]); assertEquals("com.a", l.fields["android_package"]); assertTrue(l.favorite)
        assertEquals("Other websites: https://b.com/x,y\nPIN: 1", l.notes)
        assertEquals(Kind.NOTE, r.entries[1].kind); assertEquals("body", r.entries[1].notes)
        assertEquals(listOf("folder"), r.notCarried)
    }

    @Test fun lastPass() {
        val r = ok("url,username,password,totp,extra,name,grouping,fav\nhttps://a.com,u,p,,n,A,Work,1\nhttp://sn,,,,secret text,My note,,0\nhttp://,u2,p2,,,NoSite,,0\n")
        assertEquals(Source.LASTPASS, r.source); assertEquals(listOf(Kind.LOGIN, Kind.NOTE, Kind.LOGIN), r.entries.map { it.kind })
        assertEquals("secret text", r.entries[1].notes); assertFalse("url" in r.entries[2].fields)
    }

    @Test fun dashlane() {
        val r = ok("username,username2,username3,title,password,note,url,category,otpUrl\nu,alt,,A,p,,https://a.com,,\n")
        assertEquals(Source.DASHLANE, r.source); assertEquals("Other user names: alt", r.entries.single().notes)
        val c = ok("type,account_name,account_holder,cc_number,code,expiration_month,expiration_year,routing_number,account_number,country,issuing_bank,name\n" +
            "payment_card,Sam D,,4111 1111 1111 1111,123,4,2029,,,US,,Visa\nbank,Sam D,Sam D,,,,,021,999,US,Chase,\n").entries
        assertEquals(mapOf("cardholder" to "Sam D", "number" to "4111111111111111", "expiry" to "04/29", "cvv" to "123"), c[0].fields); assertEquals("Visa", c[0].title)
        assertEquals(Kind.NOTE, c[1].kind); assertTrue("account_number: 999" in c[1].notes)
        assertEquals(Kind.NOTE, ok("title,note\nT,body\n").entries.single().kind)
    }

    @Test fun keePassXc() {
        val r = ok("\"Group\",\"Title\",\"Username\",\"Password\",\"URL\",\"Notes\",\"TOTP\",\"Icon\",\"Last Modified\",\"Created\"\n\"Root\",\"A\",\"u\",\"p\",\"https://a.com\",\"\",\"\",\"0\",\"2026-01-01T00:00:00Z\",\"2026-01-01T00:00:00Z\"\n")
        assertEquals(Source.KEEPASSXC, r.source); assertEquals(listOf("Group"), r.notCarried)
    }

    @Test fun protonPass() {
        val r = ok("type,name,url,email,username,password,note,totp,createTime,modifyTime,vault\nlogin,A,\"https://a.com, https://b.com\",me@a.com,,p,,,1,2,Personal\n" +
            "creditCard,Visa,,,,,\"{\"\"cardholderName\"\":\"\"Sam\"\",\"\"number\"\":\"\"4111\"\",\"\"expirationDate\"\":\"\"2029-04\"\",\"\"verificationNumber\"\":\"\"123\"\",\"\"pin\"\":\"\"9\"\",\"\"note\"\":\"\"\"\"}\",,1,2,Personal\n" +
            "identity,Me,,,,,\"{\"\"fullName\"\":\"\"Sam\"\"}\",,1,2,Personal\n")
        assertEquals(Source.PROTON, r.source)
        assertEquals("me@a.com", r.entries[0].fields["email"]); assertEquals("Other websites: https://b.com", r.entries[0].notes)
        assertEquals("04/29", r.entries[1].fields["expiry"]); assertEquals("PIN: 9", r.entries[1].notes)
        assertEquals(Kind.NOTE, r.entries[2].kind); assertTrue("fullName" in r.entries[2].notes)
    }

    @Test fun nordPass() {
        val r = ok("name,url,additional_urls,username,password,note,cardholdername,cardnumber,cvc,expirydate,zipcode,folder,full_name,phone_number,email,address1,address2,city,country,state,type,custom_fields\n" +
            "A,https://a.com,\"[\"\"https://b.com\"\"]\",u,p,,,,,,,,,,,,,,,,password,\nC,,,,,,Sam,4111,123,04/29,10001,,,,,,,,,,credit_card,\nI,,,,,,,,,,,,Sam D,555,,,,,,,identity,\n")
        assertEquals(Source.NORDPASS, r.source); assertEquals(listOf(Kind.LOGIN, Kind.CARD, Kind.NOTE), r.entries.map { it.kind })
        assertEquals("10001", r.entries[1].fields["zip"]); assertTrue("full_name: Sam D" in r.entries[2].notes)
    }

    @Test fun keeperIsReadOnlyWhenThePersonSaysSo() {
        val csv = "Work,A,u,p,https://a.com,n,,TFC:Keeper,otpauth://totp/x?secret=JBSWY3DP,Color,blue\n"
        assertEquals(Problem.NOT_RECOGNIZED, problem(csv))
        val e = ok(csv, keeper = true)
        assertEquals("p", e.entries.single().fields["password"]); assertEquals("n\nColor: blue", e.entries.single().notes)
        assertEquals("otpauth://totp/x?secret=JBSWY3DP", e.entries.single().fields["totp_secret"]); assertEquals(listOf("Folder"), e.notCarried)
    }

    @Test fun damagedRowsAreNamedNotGuessed() {
        val r = ok("url,username,password\nhttps://a.com,u,p\nhttps://b.com,u,pa,ss\nhttps://c.com,,\n")
        assertEquals(1, r.entries.size); assertEquals(listOf(3), r.unreadableLines); assertEquals(1, r.emptyRows)
        assertEquals(Problem.BROKEN_QUOTES, problem("url,username,password\nhttps://a.com,u,\"p\n"))
        assertEquals(Problem.EMPTY, problem("  \n")); assertEquals(Problem.NOT_RECOGNIZED, problem("date,amount\n1,2\n"))
    }

    @Test fun lineNumbersCountLineBreaksInsideCells() {
        assertEquals(listOf(4), ok("url,username,password,note\nhttps://a.com,u,p,\"x\ny\"\nhttps://b.com,u,p,n,extra\n").unreadableLines)
    }

    @Test fun spreadsheetsAndByteOrderMarksAreFine() {
        assertEquals("p", ok("\uFEFFurl;username;password\r\nhttps://a.com;u;p\r\n").entries.single().fields["password"])
        assertEquals("p", ok("url\tusername\tpassword\nhttps://a.com\tu\tp").entries.single().fields["password"])
    }

    @Test fun theSameLoginTwiceIsKeptOnceAndAnotherPasswordIsKeptToo() {
        assertEquals(2, ok("url,username,password\nhttps://a.com/1,u,p\nhttps://a.com/2,U,p\nhttps://a.com,u,q\n").entries.size)
    }

    @Test fun nothingSecretIsPrinted() { assertFalse("hunter2" in ok("url,username,password\nhttps://a.com,u,hunter2\n").entries.toString()) }
}
