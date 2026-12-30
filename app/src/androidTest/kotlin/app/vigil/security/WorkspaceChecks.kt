package app.vigil.security

import android.content.Context
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import androidx.core.content.FileProvider
import app.vigil.security.workspace.*
import app.vigil.security.vault.docs.DocImages
import app.vigil.security.vault.docs.PagePdf
import java.io.File
import java.util.UUID
import kotlinx.coroutines.runBlocking

internal fun workspaceChecks(ctx: Context) = runBlocking {
    val dir = File(ctx.cacheDir,UUID.randomUUID().toString())
    check(dir.mkdir())
    fun uri(path: String) = FileProvider.getUriForFile(ctx,ctx.packageName+".files",File(dir,path))
    fun fixture(days: Int): ByteArray {
        val b = Bitmap.createBitmap(1200,850,Bitmap.Config.ARGB_8888)
        b.eraseColor(Color.WHITE)
        val c = Canvas(b)
        val ink = Paint(Paint.ANTI_ALIAS_FLAG).apply { color = Color.BLACK; textSize = 42f }
        listOf("Example Company", "Cancellation within $days days.", "Email: invoices@example.org",
            "2026-04-01","Total GBP 12.00").forEachIndexed { i,line -> c.drawText(line,90f,100f+i*100,ink) }
        return DocImages.jpeg(b,95).also { b.recycle() }
    }
    try {
        File(dir,"one.jpg").writeBytes(fixture(15))
        File(dir,"two.pdf").writeBytes(PagePdf.write(listOf(fixture(30))))
        File(dir,"invalid.pdf").writeText("%PDF-invalid")
        val (a,skipped) = ClientFiles.batch(ctx, ClientBook("First"),listOf(uri("one.jpg"),uri("two.pdf"),uri("invalid.pdf")))
        check(skipped == listOf("invalid.pdf")) { "Expected only damaged PDF to be skipped, got $skipped" }
        val ids = a.docs.map { it.record.id }.toSet()
        val hits = a.search("Cancellation",ids)
        check(hits.size == 2 && "15" in hits.first().text && "30" in hits.last().text)
        val changes = wordingChanges(hits[0].text,hits[1].text)
        check("[1] 15" in changes && "[2] 30" in changes)
        check(ClientBook("Second").search("Cancellation",ids).isEmpty())
        val doc = a.docs.first()
        val p = doc.record.pages.single()
        check(p.marks.isNotEmpty()) { "Missing sensitive email finding" }
        val output = ClientFiles.masked(ctx,doc,listOf(p.marks + BoxMark("Manual",0f,0f,1f,.4f)))
        ClientFiles.output(ctx,uri("reviewed.pdf"),output)
        val reread = ClientFiles.scan(ctx,"reviewed.pdf",output,1)
        check("example.org" !in reread.record.pages.single().text.lowercase())
        val row = Expense("Example","2026-04-01","GBP","12.00",approved = true)
        val approved = a.update(doc.record.id) { it.copy(expense = row) }
        ClientFiles.output(ctx,uri("expenses.csv"),approved.csv().toByteArray())
        check("one.jpg" in File(dir,"expenses.csv").readText() && "two.pdf" !in approved.csv())
        val file = ClientFile(dir,"first")
        fun pass() = "Synthetic client QA".toCharArray()
        val blob = ClientArchive.create(pass()).use { it.seal(approved) }
        file.save(blob,null)
        check(runCatching { file.save(blob,null) }.isFailure)
        ClientFiles.output(ctx,uri("copy.vclient"),file.read())
        val copy = ClientFiles.input(ctx,uri("copy.vclient"),ClientBook.MAX_ARCHIVE)
        val other = ClientFile(dir,"restored")
        ClientArchive.create(pass(),copy).use { archive ->
            check(ClientArchive.matches(approved,archive.read(copy)))
            other.save(copy,null)
            check(ClientArchive.matches(approved,archive.read(other.read())))
        }
    } finally { dir.deleteRecursively() }
}
