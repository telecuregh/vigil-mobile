package app.vigil.security.enterprise

import app.vigil.security.enterprise.CommandBrake.Verdict
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class CommandBrakeTest {
    private val hour = CommandBrake.HOUR_MS
    private val t0 = 1_800_000_000_000L
    private var stored: String? = null
    /** A command on a phone the person enrolled in an organization, unless said otherwise. */
    private fun order(id: Long, type: String, issuedAt: Long?, expiresAt: Long?, signed: Boolean?, on: Enrollment = Enrollment.ORGANIZATION) = CommandBrake.Incoming(id, type, issuedAt, expiresAt, signed, on)
    private fun brake() = CommandBrake({ stored }, { stored = it })

    /** A correctly signed, fresh command. */
    private fun signed(id: Long, type: String, now: Long = t0) = order(id, type, now - 1_000, now + 24 * hour, true)
    private fun plain(id: Long, type: String, now: Long = t0) = order(id, type, now - 1_000, now + 7 * 24 * hour, null)
    private fun run(b: CommandBrake, c: CommandBrake.Incoming, now: Long = t0, result: String = "done"): Verdict {
        val v = b.check(c, now)
        when (v) {
            is Verdict.Run -> { b.record(c.id, c.type, now, "interrupted before it finished", true, c.issuedAt); b.record(c.id, c.type, now, result, true, c.issuedAt) }
            is Verdict.Refuse -> b.record(c.id, c.type, now, v.result, false, c.issuedAt)
            is Verdict.Replay, Verdict.Busy -> Unit
        }
        return v
    }
    private fun refusal(v: Verdict): String { assertTrue("expected a refusal, got $v", v is Verdict.Refuse); return (v as Verdict.Refuse).result }

    @Test fun aFreshSignedLockRuns() {
        assertEquals(Verdict.Run, brake().check(signed(1, "LOCK_DEVICE"), t0))
    }

    @Test fun theSameCommandIdRunsOnceAndRepeatsItsAnswer() {
        val b = brake()
        assertEquals(Verdict.Run, run(b, signed(7, "LOCK_DEVICE"), result = "device locked"))
        assertEquals(Verdict.Replay("device locked"), b.check(signed(7, "LOCK_DEVICE"), t0 + 5_000))
        // The very same command sent again without its signature is still the same command: it is not run again.
        assertEquals(Verdict.Replay("device locked"), b.check(order(7, "LOCK_DEVICE", t0 - 1_000, t0 + 24 * hour, null), t0 + 6_000))
        assertEquals(1, b.ranInLastHour("LOCK_DEVICE", t0 + 6_000))
    }

    @Test fun aNewCommandThatReusesAnOldIdIsNotMistakenForARepeat() {
        // The console's database can hand out an id again after old rows were deleted. What identifies a command is its
        // id, type and issue time together, and the signature covers all three.
        val b = brake()
        assertEquals(Verdict.Run, run(b, signed(7, "LOCK_DEVICE"), result = "device locked"))
        val later = t0 + 3 * hour
        assertEquals("a later lock with the same id is a new command", Verdict.Run, run(b, signed(7, "LOCK_DEVICE", later), later, "device locked again"))
        assertEquals("a different kind of command with the same id is a new command", Verdict.Run, b.check(signed(7, "RING", later), later))
        // Each of the two locks still answers a repeat of itself with its own result.
        assertEquals(Verdict.Replay("device locked"), b.check(signed(7, "LOCK_DEVICE"), later + 1_000))
        assertEquals(Verdict.Replay("device locked again"), b.check(signed(7, "LOCK_DEVICE", later), later + 1_000))
        // A console that sends no issue time (an older server): id and type are all there is to go by.
        assertEquals(Verdict.Run, run(b, order(9, "FORCE_UPDATE", null, null, null), later, "shown"))
        assertEquals(Verdict.Replay("shown"), b.check(order(9, "FORCE_UPDATE", null, null, null), later + 2_000))
    }

    @Test fun aCommandInterruptedMidwayIsNotRunAgain() {
        val b = brake()
        assertEquals(Verdict.Run, b.check(signed(3, "WIPE_VAULT"), t0))
        b.record(3, "WIPE_VAULT", t0, "interrupted before it finished", true)   // the app dies here
        val afterRestart = brake()
        assertEquals(Verdict.Replay("interrupted before it finished"), afterRestart.check(signed(3, "WIPE_VAULT"), t0 + 60_000))
    }

    @Test fun whatIsDoneToAPersonOrTheirPhoneMustBeSigned() {
        for (type in listOf("WIPE_DEVICE", "WIPE_VAULT", "UNENROLL", "LOCK_DEVICE", "LOCK_VAULT", "LOCATE", "RING", "MESSAGE")) {
            val b = brake()
            assertTrue(type, refusal(b.check(order(1, type, t0, t0 + hour, null), t0)).startsWith("refused: not signed"))
            assertTrue(type, refusal(b.check(order(2, type, t0, t0 + hour, false), t0)).startsWith("refused: the signature does not match"))
            // A signature without the times it covers is not a signature.
            assertTrue(type, refusal(b.check(order(3, type, null, null, true), t0)).startsWith("refused: not signed"))
            assertEquals(type, Verdict.Run, b.check(order(4, type, t0, t0 + hour, true), t0))
        }
    }

    @Test fun harmlessCommandsFromAnOlderConsoleStillRunUnsigned() {
        val b = brake()
        for ((i, type) in listOf("SYNC_NOW", "FORCE_UPDATE").withIndex())
            assertEquals(type, Verdict.Run, b.check(order(i + 1L, type, null, null, null), t0))
        // But a signature that is present and wrong is refused on any command.
        assertTrue(refusal(b.check(order(9, "MESSAGE", t0, t0 + hour, false), t0)).contains("signature"))
    }

    @Test fun oldExpiredAndFutureDatedCommandsAreRefused() {
        val b = brake()
        val old = order(1, "WIPE_DEVICE", t0 - 25 * hour, t0 + hour, true)
        assertEquals("refused: too old (issued 25 hours ago)", refusal(b.check(old, t0)))
        assertEquals(Verdict.Run, b.check(order(2, "WIPE_DEVICE", t0 - 23 * hour, t0 + hour, true), t0))
        assertTrue(refusal(b.check(order(3, "LOCK_DEVICE", t0 - hour, t0 - 1, true), t0)).startsWith("refused: expired"))
        assertTrue(refusal(b.check(order(4, "LOCK_DEVICE", t0 + hour, t0 + 2 * hour, true), t0)).startsWith("refused: dated in the future"))
        // Harmless commands get a week.
        assertEquals(Verdict.Run, b.check(order(5, "MESSAGE", t0 - 3 * 24 * hour, t0 + hour, true), t0))
        assertTrue(refusal(b.check(order(6, "MESSAGE", t0 - 8 * 24 * hour, t0 + hour, true), t0)).startsWith("refused: too old"))
    }

    @Test fun ageIsJudgedByTheConsoleClockWhenThePhoneClockIsWrong() {
        val b = brake()
        val c = order(1, "LOCK_DEVICE", t0 - 60_000, t0 + 24 * hour, true)
        // The phone believes it is three days later (or three days earlier): the console's clock decides.
        assertEquals(Verdict.Run, b.check(c, phoneNow = t0 + 72 * hour, serverNow = t0))
        assertEquals(Verdict.Run, b.check(c, phoneNow = t0 - 72 * hour, serverNow = t0))
        assertTrue(refusal(b.check(c, phoneNow = t0, serverNow = t0 + 30 * hour)).startsWith("refused: expired"))
    }

    @Test fun aWipeRunsOncePerHour() {
        val b = brake()
        assertEquals(Verdict.Run, run(b, signed(1, "WIPE_VAULT")))
        assertEquals("refused: too many WIPE_VAULT commands in an hour (limit 1)", refusal(run(b, signed(2, "WIPE_VAULT", t0 + 60_000), t0 + 60_000)))
        // A different type has its own limit.
        assertEquals(Verdict.Run, run(b, signed(3, "LOCK_DEVICE", t0 + 61_000), t0 + 61_000))
        // After the hour a NEW wipe command is accepted; the refused id 2 stays refused for good.
        val later = t0 + hour + 120_000
        // (The console sends a command again exactly as it was first sent, issue time included.)
        assertEquals(Verdict.Replay("refused: too many WIPE_VAULT commands in an hour (limit 1)"), b.check(signed(2, "WIPE_VAULT", t0 + 60_000), later))
        assertEquals(Verdict.Run, run(b, signed(4, "WIPE_VAULT", later), later))
    }

    @Test fun everyTypeHasItsDocumentedHourlyLimit() {
        for ((type, limit) in CommandBrake.HOURLY_LIMIT) {
            stored = null
            val b = brake()
            // Stay under the shared limit for disruptive commands so this test is about the type's own limit.
            val n = if (type in CommandBrake.DISRUPTIVE) minOf(limit, CommandBrake.TOTAL_DISRUPTIVE_PER_HOUR) else limit
            for (i in 1..n) assertEquals("$type #$i", Verdict.Run, run(b, if (type in CommandBrake.SIGNED) signed(i.toLong(), type) else plain(i.toLong(), type)))
            val next = if (type in CommandBrake.SIGNED) signed(999, type) else plain(999, type)
            assertTrue(type, refusal(b.check(next, t0 + 1)).startsWith("refused: too many"))
            assertEquals(type, n, b.ranInLastHour(type, t0 + 1))
        }
        // Commands with no limit of their own are never refused for volume.
        stored = null
        val b = brake()
        for (i in 1..200) assertEquals(Verdict.Run, run(b, plain(i.toLong(), "SYNC_NOW")))
    }

    @Test fun disruptiveCommandsShareOneHourlyBudget() {
        val b = brake()
        var id = 0L
        // 6 device locks + 4 vault locks = 10, each under its own limit of 6.
        repeat(6) { assertEquals(Verdict.Run, run(b, signed(++id, "LOCK_DEVICE"))) }
        repeat(4) { assertEquals(Verdict.Run, run(b, signed(++id, "LOCK_VAULT"))) }
        assertEquals("refused: too many lock, wipe and unenroll commands in an hour (limit 10)", refusal(b.check(signed(++id, "UNENROLL"), t0 + 1)))
        // Harmless commands are not part of that budget.
        assertEquals(Verdict.Run, b.check(signed(++id, "MESSAGE"), t0 + 1))
    }

    @Test fun theLimitsSurviveARestart() {
        assertEquals(Verdict.Run, run(brake(), signed(1, "WIPE_DEVICE")))
        val restarted = brake()
        assertTrue(refusal(restarted.check(signed(2, "WIPE_DEVICE", t0 + 1_000), t0 + 1_000)).startsWith("refused: too many WIPE_DEVICE"))
        assertEquals(Verdict.Replay("done"), restarted.check(signed(1, "WIPE_DEVICE"), t0 + 2_000))
    }

    @Test fun settingTheClockBackDoesNotFreeTheBudget() {
        val b = brake()
        assertEquals(Verdict.Run, run(b, signed(1, "UNENROLL")))
        val yesterday = t0 - 24 * hour
        assertTrue(refusal(b.check(signed(2, "UNENROLL", yesterday), yesterday)).startsWith("refused: too many UNENROLL"))
    }

    @Test fun unreadableHistoryPausesTheDangerousCommandsForAnHour() {
        stored = "{ this is not what the brake wrote"
        val b = brake()
        assertTrue(refusal(b.check(signed(1, "WIPE_DEVICE"), t0)).contains("could not be read"))
        assertTrue(refusal(b.check(signed(2, "LOCK_DEVICE"), t0 + 30 * 60_000)).contains("could not be read"))
        assertEquals(Verdict.Run, b.check(signed(3, "MESSAGE"), t0))
        // The pause itself is saved, so restarting the app does not skip it; after the hour things work again.
        val restarted = brake()
        assertTrue(refusal(restarted.check(signed(4, "LOCK_DEVICE", t0 + 1_000), t0 + 1_000)).contains("could not be read"))
        val later = t0 + hour + 1
        assertEquals(Verdict.Run, restarted.check(signed(5, "LOCK_DEVICE", later), later))
    }

    @Test fun aStoreThatThrowsIsTreatedAsUnreadable() {
        val b = CommandBrake({ throw IllegalStateException("disk") }, { })
        assertTrue(refusal(b.check(signed(1, "WIPE_VAULT"), t0)).contains("could not be read"))
        assertEquals(Verdict.Run, b.check(plain(2, "SYNC_NOW"), t0))
    }

    @Test fun refusalsAllStartWithTheWordTheConsoleLooksFor() {
        val b = brake()
        val refusals = listOf(
            b.check(order(1, "WIPE_DEVICE", t0, t0 + hour, null), t0),
            b.check(order(2, "WIPE_DEVICE", t0, t0 + hour, false), t0),
            b.check(order(3, "LOCK_DEVICE", t0 - 30 * hour, t0 + hour, true), t0),
            b.check(order(4, "LOCK_DEVICE", t0 - hour, t0 - 1, true), t0),
        )
        for (v in refusals) assertTrue(refusal(v).startsWith("refused: "))
    }

    @Test fun oldAnswersAreForgottenButTheLastHourNeverIs() {
        val b = brake()
        // 400 sync commands over many hours: only the newest ones are kept.
        for (i in 1..400L) run(b, plain(i, "SYNC_NOW", t0 + i * hour), t0 + i * hour)
        val end = t0 + 401 * hour
        assertEquals(Verdict.Run, b.check(plain(1, "SYNC_NOW", end), end))               // long forgotten: treated as new
        assertEquals(Verdict.Replay("done"), b.check(plain(400, "SYNC_NOW", t0 + 400 * hour), end))   // recent, sent again as it was: remembered
        assertTrue(stored!!.length < 40_000)
        // Everything inside the last hour is kept even past the cap.
        stored = null
        val busy = brake()
        for (i in 1..350L) run(busy, plain(i, "SYNC_NOW", t0 + i), t0 + i)
        assertEquals(Verdict.Replay("done"), busy.check(plain(1, "SYNC_NOW", t0 + 1), t0 + 400))
    }

    // ---- R2 m3: only a command that took effect uses up the hour; deciding and noting are one step -------------------

    /** The way the app handles a command: claim, carry out, finish. */
    private fun handle(b: CommandBrake, c: CommandBrake.Incoming, now: Long = t0, result: String = "done"): Verdict {
        val v = b.claim(c, now)
        if (v is Verdict.Run) b.finish(c.id, c.type, now, result, CommandBrake.tookEffect(result), c.issuedAt)
        return v
    }

    @Test fun aWipeThatDidNothingDoesNotUseUpTheHour() {
        val b = brake()
        // Device admin was not switched on yet: the wipe changed nothing on the phone.
        assertEquals(Verdict.Run, handle(b, signed(1, "WIPE_DEVICE"), result = "device admin not activated — cannot wipe the device (vault-only wipe still available)"))
        assertEquals(0, b.ranInLastHour("WIPE_DEVICE", t0 + 1))
        // Ten minutes later, with device admin on, the real wipe is accepted.
        val later = t0 + 10 * 60_000
        assertEquals(Verdict.Run, handle(b, signed(2, "WIPE_DEVICE", later), later, "wipe initiated"))
        assertEquals(1, b.ranInLastHour("WIPE_DEVICE", later + 1))
        // That one took effect, so a third inside the hour is refused as before.
        assertEquals("refused: too many WIPE_DEVICE commands in an hour (limit 1)", refusal(handle(b, signed(3, "WIPE_DEVICE", later + 60_000), later + 60_000)))
        // The first command, sent again, still gets its own answer and is not run again.
        assertTrue((b.check(signed(1, "WIPE_DEVICE"), later + 2) as Verdict.Replay).result.startsWith("device admin not activated"))
    }

    @Test fun aLockThatFailedDoesNotCountButOneThatWorkedDoes() {
        val b = brake()
        assertEquals(Verdict.Run, handle(b, signed(1, "LOCK_DEVICE"), result = "lock failed: no permission"))
        assertEquals(Verdict.Run, handle(b, signed(2, "LOCK_DEVICE", t0 + 1_000), t0 + 1_000, "device locked"))
        assertEquals(1, b.ranInLastHour("LOCK_DEVICE", t0 + 2_000))
    }

    @Test fun attemptsThatDoNothingHaveTheirOwnSmallLimit() {
        val b = brake()
        val failed = "device admin not activated — cannot lock the device (vault-only lock still available)"
        for (i in 1..CommandBrake.IDLE_ATTEMPTS_PER_HOUR)
            assertEquals("attempt $i", Verdict.Run, handle(b, signed(i.toLong(), "LOCK_DEVICE", t0 + i), t0 + i, failed))
        val next = refusal(handle(b, signed(99, "LOCK_DEVICE", t0 + 100), t0 + 100))
        assertTrue(next, next.startsWith("refused: LOCK_DEVICE was tried ${CommandBrake.IDLE_ATTEMPTS_PER_HOUR} times in an hour without doing anything"))
        // The hourly limit itself was never touched, and the pause ends with the hour.
        assertEquals(0, b.ranInLastHour("LOCK_DEVICE", t0 + 200))
        val later = t0 + hour + 1_000
        assertEquals(Verdict.Run, handle(b, signed(100, "LOCK_DEVICE", later), later, "device locked"))
    }

    @Test fun whatCountsAsHavingTakenEffect() {
        for (ok in listOf("device locked", "wipe initiated", "locked", "wiped", "unenrolled", "location reported", "shown", "ok", "update check triggered", "ringing for up to 60 s"))
            assertTrue(ok, CommandBrake.tookEffect(ok))
        for (not in listOf("device admin not activated — cannot lock the device (vault-only lock still available)", "lock failed: boom", "wipe failed: boom",
            "error: timeout", "unknown command", "could not ring: notifications are turned off for ShieldLark on this phone", "", "refused: too old"))
            assertEquals(not, false, CommandBrake.tookEffect(not))
    }

    @Test fun twoCheckInsAtOnceCannotBothRunTheSameCommand() {
        val b = brake()
        val c = signed(5, "LOCK_DEVICE")
        // Check-in A is told to run it. Before A has finished, check-in B arrives with the same command.
        assertEquals(Verdict.Run, b.claim(c, t0))
        assertEquals(Verdict.Busy, b.claim(c, t0 + 5))
        assertEquals(Verdict.Busy, b.claim(c, t0 + 9))
        // While it is being carried out it already counts, so a second wipe cannot start beside a first one either.
        assertEquals(Verdict.Run, b.claim(signed(6, "WIPE_VAULT"), t0 + 10))
        assertTrue(refusal(b.claim(signed(7, "WIPE_VAULT", t0 + 11), t0 + 11)).startsWith("refused: too many WIPE_VAULT"))
        // A finishes: from now on the command answers with its result.
        b.finish(c.id, c.type, t0 + 20, "device locked", tookEffect = true, issuedAt = c.issuedAt)
        assertEquals(Verdict.Replay("device locked"), b.claim(c, t0 + 30))
        assertEquals(1, b.ranInLastHour("LOCK_DEVICE", t0 + 40))
    }

    @Test fun manyThreadsClaimingOneCommandGetExactlyOneRun() {
        val b = brake()
        val c = signed(11, "UNENROLL")
        val verdicts = java.util.Collections.synchronizedList(ArrayList<Verdict>())
        val start = java.util.concurrent.CountDownLatch(1)
        val threads = (1..16).map { Thread { start.await(); verdicts += b.claim(c, t0) } }
        threads.forEach { it.start() }; start.countDown(); threads.forEach { it.join() }
        assertEquals(1, verdicts.count { it == Verdict.Run })
        assertEquals(15, verdicts.count { it == Verdict.Busy })
    }

    @Test fun aClaimedCommandInterruptedByARestartIsNotRunAgainAndStillCounts() {
        val b = brake()
        assertEquals(Verdict.Run, b.claim(signed(3, "WIPE_VAULT"), t0))   // the app dies before finish()
        val afterRestart = brake()
        assertEquals(Verdict.Replay(CommandBrake.INTERRUPTED), afterRestart.claim(signed(3, "WIPE_VAULT"), t0 + 60_000))
        // Nobody knows how far it got, so it keeps its place in the hour.
        assertEquals(1, afterRestart.ranInLastHour("WIPE_VAULT", t0 + 60_000))
    }

    @Test fun aRefusalIsNotedInTheSameStepAndNeverCounts() {
        val b = brake()
        val unsigned = order(21, "LOCK_DEVICE", t0, t0 + hour, null)
        assertTrue(refusal(b.claim(unsigned, t0)).startsWith("refused: not signed"))
        assertEquals(Verdict.Replay("refused: not signed by the ShieldLark server"), b.claim(unsigned, t0 + 1_000))
        assertEquals(0, b.ranInLastHour("LOCK_DEVICE", t0 + 2_000))
    }

    @Test fun aReusedIdIsStillANewCommandWhenClaimed() {
        // The lead's identity rule (id, type and issue time together) holds on the new path too.
        val b = brake()
        assertEquals(Verdict.Run, handle(b, signed(7, "LOCK_DEVICE"), result = "device locked"))
        val later = t0 + 3 * hour
        assertEquals(Verdict.Run, handle(b, signed(7, "LOCK_DEVICE", later), later, "device locked again"))
        assertEquals(Verdict.Replay("device locked"), b.claim(signed(7, "LOCK_DEVICE"), later + 1_000))
        assertEquals(Verdict.Replay("device locked again"), b.claim(signed(7, "LOCK_DEVICE", later), later + 1_000))
    }

    @Test fun recordsWrittenBeforeTheCountedFieldStillCount() {
        // What an earlier build of this version saved: no "counted" field. Such a record counts when it ran.
        stored = """{"handled":[{"id":1,"type":"WIPE_VAULT","at":$t0,"result":"wiped","ran":true,"issuedAt":${t0 - 1_000}}],"lockedUntil":0}"""
        val b = brake()
        assertEquals(1, b.ranInLastHour("WIPE_VAULT", t0 + 1_000))
        assertTrue(refusal(b.claim(signed(2, "WIPE_VAULT", t0 + 1_000), t0 + 1_000)).startsWith("refused: too many WIPE_VAULT"))
    }

    @Test fun theSignedTextMatchesTheServers() {
        // Same string as commandSignedText() in server/src/brakes.ts; the server test checks the other side.
        assertEquals("vigil-command-v1|0f1e2d3c4b5a69788796a5b4c3d2e1f0|42|WIPE_DEVICE|1800000000000|1800086400000",
            CommandBrake.signedText("0f1e2d3c4b5a69788796a5b4c3d2e1f0", 42, "WIPE_DEVICE", 1_800_000_000_000L, 1_800_086_400_000L))
    }

    // ---- Whose phone is it ------------------------------------------------------------------------------------------------

    private val everything = CommandBrake.SIGNED + setOf("LOCATE", "RING", "MESSAGE", "SOMETHING_NEW")

    @Test fun aPersonalPhoneRefusesEveryCommandThatControlsIt_evenPerfectlySigned() {
        for (kind in listOf(Enrollment.PERSONAL, Enrollment.UNCONFIRMED)) {
            stored = null; val b = brake()
            everything.forEachIndexed { i, type ->
                val answer = refusal(b.claim(order(100L + i, type, t0 - 1_000, t0 + hour, true, on = kind), t0, t0))
                assertTrue("$kind $type: $answer", answer.startsWith("refused: "))
                assertEquals("$type did not count as run", 0, b.ranInLastHour(type, t0))
            }
            for (type in listOf("SYNC_NOW", "FORCE_UPDATE")) assertEquals(type, Verdict.Run, b.claim(order(200, type, null, null, null, on = kind), t0))
        }
    }

    @Test fun aPhoneThePersonEnrolledInAnOrganizationStillObeys() {
        for (type in listOf("LOCK_DEVICE", "WIPE_VAULT", "LOCATE", "MESSAGE")) { stored = null; assertEquals(type, Verdict.Run, brake().claim(order(1, type, t0 - 1_000, t0 + hour, true), t0, t0)) }
    }

    @Test fun renamingTheOrganizationOnTheServerChangesNothing() {
        // The attack: answer 401, let the phone reconnect, name its organization something else, send WIPE_VAULT.
        // The phone's record was written at its first answer and does not look at names again.
        val recorded = Enrollment.parse(Enrollment.settle(registered = true, groupName = "Direct customers", log = emptyList()).name)!!
        assertEquals(Enrollment.PERSONAL, recorded)
        assertTrue(refusal(brake().claim(order(1, "WIPE_VAULT", t0 - 1_000, t0 + hour, true, on = recorded), t0, t0)).contains("personal phones"))
        // And if the name was changed before the update that brought the record, the phone asks its owner and refuses meanwhile.
        assertEquals(Enrollment.UNCONFIRMED, Enrollment.settle(registered = true, groupName = "Acme Corp", log = listOf("Reconnected to the ShieldLark console", "Device registered with the ShieldLark console")))
    }

    @Test fun aPhoneFromBeforeTheRecordIsSettledFromItsOwnLog() {
        val joined = Enrollment.LOG_JOINED; val left = Enrollment.LOG_LEFT
        assertEquals("never registered", Enrollment.PERSONAL, Enrollment.settle(false, "", listOf(joined)))
        assertEquals("the person typed a code here", Enrollment.ORGANIZATION, Enrollment.settle(true, "Acme Corp", listOf("x", joined, "y")))
        assertEquals("newest first: joined again after leaving", Enrollment.ORGANIZATION, Enrollment.settle(true, "Acme Corp", listOf(joined, left, joined)))
        assertEquals("left, then registered by a license", Enrollment.UNCONFIRMED, Enrollment.settle(true, "Acme Corp", listOf(left, joined)))
        assertEquals("the log no longer goes back that far", Enrollment.UNCONFIRMED, Enrollment.settle(true, "Acme Corp", emptyList()))
        assertEquals(Enrollment.UNCONFIRMED, Enrollment.settle(true, "", emptyList()))
        assertEquals("a damaged record is not an organization", Enrollment.UNCONFIRMED, Enrollment.parse("ORGANISATION")); assertEquals(null, Enrollment.parse(null))
    }

    @Test fun `an old joined entry beside the personal group's name asks instead of handing over control`() {
        assertEquals(Enrollment.UNCONFIRMED, Enrollment.settle(true, "Direct customers", listOf("x", Enrollment.LOG_JOINED)))
    }

    @Test fun whatAMessageSaysAndHowLongARingLastsAreSignedToo() {
        fun value(type: String, payload: String) = CommandBrake.signedValue(type, kotlinx.serialization.json.Json.parseToJsonElement(payload) as kotlinx.serialization.json.JsonObject)
        assertEquals("Come back | please", value("MESSAGE", """{"text":"Come back | please"}""")); assertEquals("60", value("RING", """{"seconds":60}"""))
        assertEquals("", value("MESSAGE", "{}")); assertEquals("", value("RING", "{}"))
        for (t in listOf("LOCATE", "LOCK_DEVICE", "SYNC_NOW")) assertEquals(t, null, value(t, """{"text":"x"}"""))
        // The exact text of server/src/brakes.ts, payloadSignedText.
        assertEquals("vigil-command-payload-v1|abc|7|RING|1|2|60", CommandBrake.payloadText("abc", 7, "RING", 1, 2, "60"))
        assertEquals("vigil-command-v1|abc|7|RING|1|2", CommandBrake.signedText("abc", 7, "RING", 1, 2))
    }
}
