package app.vigil.security.screening

import android.app.Notification

/** A hidden preview is not evidence about the contents of a message. */
internal object NoticePreview {
    private val generic = Regex("""(?i)(?:(?:you have |you received )?(?:(?:a|one|\d+) )?(?:(?:new|unread|incoming) )?(?:messages?|emails?|notifications?)|(?:message |notification )?(?:content |preview )?(?:hidden|redacted)|(?:unlock|tap|open app) to (?:view|read|see)(?: (?:the |your )?(?:message|content|notification)s?)?)""")
    fun placeholder(text:String):Boolean {
        val clean = text.replace(Regex("""[\p{Cf}]"""),"").trim().trimEnd('.', '!', '…').trim()
        return clean.isEmpty() || (clean.length <= 160 && generic.matches(clean.replace(Regex("""\s+""")," ")))
    }

    /** [ids]: what Android says about who wrote it: "tel:+15551234567", an entry of the address book, or the number inside a chat id. */
    data class Item(val sender:String, val text:String, val ids:List<String> = emptyList())

    /**
     * The numbers and address book entries in [raw], the marks an app put on a message. A name is not one of them: anybody can take a
     * name. A chat id such as "15551234567@s.whatsapp.net" starts with the number the account is registered to.
     */
    fun identities(raw:List<String?>):List<String> = raw.mapNotNull { r ->
        val s=r?.trim().orEmpty()
        when {
            s.startsWith("tel:",true) -> runCatching { java.net.URLDecoder.decode(s.drop(4).replace("+","%2B"),"UTF-8") }.getOrDefault(s.drop(4)).filter { it.isDigit() || it=='+' }.takeIf { n -> n.count(Char::isDigit)>=7 }?.let { "tel:$it" }
            s.startsWith("content://com.android.contacts/contacts/") -> s
            else -> chatId.matchEntire(s)?.groupValues?.get(1)?.let { "tel:+$it" }
        }
    }.distinct().take(4)
    private val chatId = Regex("""(\d{8,15})(?::\d+)?@(?:s\.whatsapp\.net|c\.us)""")

    fun select(title:String, small:String, expanded:String, lines:List<String>, latest:Item?):Item? {
        val sender = latest?.sender?.takeUnless(::placeholder) ?: title.takeUnless(::placeholder).orEmpty()
        // Never go back to another message when the newest structured message is hidden or an attachment.
        if (latest != null) return latest.text.takeUnless(::placeholder)?.let { Item(sender,it,latest.ids) }
        val body = when {
            !placeholder(expanded) && (placeholder(small) || expanded.startsWith(small.trimEnd('.', '…'))) -> expanded
            !placeholder(small) -> small
            else -> lines.lastOrNull()?.takeUnless(::placeholder) ?: return null
        }
        return Item(sender,body)
    }

    @Suppress("DEPRECATION")
    fun arrival(n: Notification, posted: Long): Long {
        val parts = n.extras?.getParcelableArray(Notification.EXTRA_MESSAGES)
        val latest = if (parts.isNullOrEmpty()) null else runCatching {
            Notification.MessagingStyle.Message.getMessagesFromBundleArray(parts).lastOrNull()?.timestamp
        }.getOrNull()
        return minOf(posted, latest?.takeIf { it > 0L } ?: n.`when`.takeIf { it > 0L } ?: posted)
    }

    @Suppress("DEPRECATION")
    fun read(n:Notification):Item? {
        val ex=n.extras ?: return null
        val messages=ex.getParcelableArray(Notification.EXTRA_MESSAGES)
        val latest=if (!messages.isNullOrEmpty()) {
            val message=runCatching { Notification.MessagingStyle.Message.getMessagesFromBundleArray(messages).lastOrNull() }.getOrNull() ?: return null
            val person=message.senderPerson
            val sender=person?.name?.toString() ?: return null // An outgoing reply has no sender.
            // In a chat with one person the notification can name that person where the message does not.
            val people=if (ex.getBoolean(Notification.EXTRA_IS_GROUP_CONVERSATION,false)) emptyList()
                else runCatching { ex.getParcelableArrayList<android.app.Person>(Notification.EXTRA_PEOPLE_LIST) }.getOrNull().orEmpty().takeIf { it.size==1 }.orEmpty()
            Item(sender,message.text?.toString().orEmpty(),identities(listOf(person.uri,person.key)+people.flatMap { listOf(it.uri,it.key) }))
        } else null
        fun field(key:String)=ex.getCharSequence(key)?.toString().orEmpty()
        return select(field(Notification.EXTRA_TITLE),field(Notification.EXTRA_TEXT),field(Notification.EXTRA_BIG_TEXT),
            ex.getCharSequenceArray(Notification.EXTRA_TEXT_LINES)?.map { it.toString() }.orEmpty(),latest)
    }
}
