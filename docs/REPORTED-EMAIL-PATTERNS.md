# Learning from reported email scams

See the [follow-up archive check](ARCHIVE-CHECK.md) for the latest comparison.

## Results against e4b9f64

| Measure | Previous | Updated |
|---|---:|---:|
| Phishing detected | 974/1,000 | 987/1,000 |
| Ordinary emails flagged | 69/1,000 | 61/1,000 |
| High or critical warnings on ordinary emails | 16/1,000 | 7/1,000 |
| Missed voicemail or fax messages | 13/52 | 6/52 |
| Missed employment scams | 6/49 | 2/49 |
| Missed shared document scams | 3/60 | 1/60 |
| Phishing detected on even record IDs | 487/502 | 494/502 |
| Ordinary emails flagged on even record IDs | 36/498 | 33/498 |

Only odd-numbered message bodies were reviewed for the new rules. The even half shares templates with them and both groups have been assessed previously. The high or critical alerts are a subset of the ordinary email alerts. Seven remain. Link risk checks still apply, even to a routine-looking notice.

The SMS counts stayed unchanged. One of 500 ordinary messages triggered a warning. Vigil flagged 316 of 414 development reports and 961 of 1,241 reserved reports. The 48 fictional pairs produced the intended outcome in email and SMS mode, including twelve pairs added in this update. These comparisons guided development and cannot establish real-world performance.

Run `tools/message-eval/run.sh` with the datasets described below to update the counts and the local searchable `docs/Vigil-examples.html`. The final focused Android run passed 17 tests covering context, notices, and reported requests.

## Why the request matters

A [public voicemail discussion](https://www.reddit.com/r/Scams/comments/1g6i199) illustrates the uncertainty of a message that doesn't match the recipient's phone setup. The [University of Puget Sound incident](https://blogs.pugetsound.edu/infosec/the-phish-tank/1283) documents a playback link leading away from the expected service. Vigil checks for a recording or fax, a prompt to access it with a login, and a link or pressure to respond. This is a reason to check independently. A voicemail notification alone is insufficient.

A [BBB employment report](https://www.bbb.org/scamtracker/lookupscam/1183310) and [FTC guidance on fake recruiters](https://consumer.ftc.gov/consumer-alerts/2025/07/job-scammers-are-looking-hire-you) describe requests for sensitive information during hiring. Vigil looks for a direct request for identity documents and bank information together. A reminder to bring ID to reception is different.

[Brown University](https://it.brown.edu/phish-bowl-alerts/document-or-item-shared-you-variety) describes how a familiar name can appear in a deceptive sharing invitation. An expiring link combined with an immediate request to respond warrants extra attention. A document invitation or expiry date alone does not trigger this check.

A [BBB renewal report](https://www.bbb.org/scamtracker/lookupscam/1343752) illustrates a suspicious purchase receipt. Vigil keeps a warning for a supplied cancellation number, but gives less weight to an optional contact alongside a cancellation policy when there is no charge, urgency or link. The scanner also distinguishes a settled invoice from a problem and a new-job greeting from a prize announcement. Other claims in the same email still count.

## Scope

Reports are leads, not independently verified labels. The [12 additional pairs](../tools/message-eval/reported.tsv) use original fictional wording, reserved domains and fictional phone numbers. These examples are development checks. No reporter details or live destinations were copied into the app. The [evaluation procedure](PUBLIC-MESSAGE-CHECK.md) uses offline JVM tests of the Android code. The [previous run](EMAIL-FALSE-ALARMS.md) is the baseline. The external email sample is synthetic and its templates recur. Public SMS reports are unverified and do not measure accuracy.
