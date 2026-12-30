# Personal protection across channels

## Android 2.45

Ask Vigil **“Compare my alerts”** or open **Cases → Attack stories**. If an email warned about an invoice link and a WhatsApp warning later points to the same host, Vigil shows the order, the reason for concern and a way to check. Open either warning to inspect the original details while they remain in the log. Ask **“Why?”** to review the same pair.

The comparison uses the most recent matching pair of strong warnings from open cases in the last 24 hours. It ignores cleared, muted and private review cases. It compares flagged destinations by normalized host, excluding known shared providers. A match can cover different pages on one site. A forwarded message can produce a match. A call and SMS can also match by the full number after removing formatting. Country code differences can prevent a match. Neither result identifies the sender.

Email, SMS and supported notification previews depend on permissions, plans and what Android makes visible. Channel labels cover WhatsApp, Signal, Telegram, Messenger and structured Instagram message notifications. Hidden previews, unavailable history and unsupported apps can leave gaps. A photo, QR check or private message review can name the channels where Vigil recently flagged a risky destination. These comparisons run locally and leave the detector score unchanged.

## Next product tests

| User decision | Existing Android components | Proposed acceptance test |
|---|---|---|
| Is this an expected follow-up? | Mail memory, message intent and sender checks | Compare a user-initiated registration, an unsolicited lookalike and a compromised familiar sender. Explain which prior action fits and which request changed. |
| Should I pay this invoice? | Trusted payees, receipt scanner and payment checks | Compare a normal renewal with a bank change followed by pressure in chat. Show the changed destination in masked form. A known sender alone must never approve the change. |
| Is my relative really asking for help? | Family code word, caregiver features and voice/video analysis | Test a real emergency, a replay and inconclusive media. Offer independent verification. Keep message content and family secrets out of shared alerts. |
| Should I approve this sign-in? | QR and website checks, breach monitor and code-request warnings | Compare a user-initiated login with an unsolicited approval. Distinguish seeing a site from approving a request or losing an account. |
| Is this relationship turning into financial pressure? | Romance and unusual payment rules | Test slow conversations that shift to crypto deposits or withdrawal fees alongside ordinary dating and investing conversations. Avoid inferring fraud from a topic alone. |

For each scenario, measure missed harmful requests, false warnings on legitimate messages, incorrect links between unrelated events and time to a usable answer. Split evaluation by conversation and sender. Keep real inboxes out of test fixtures. Measure each language and channel separately before making accuracy claims.
