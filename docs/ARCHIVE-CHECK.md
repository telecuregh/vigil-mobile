# Vigil Android email evaluation

## Android 2.42.1 compared with 2.42.0

Vigil now distinguishes software descriptions from requests to act, a sales contact from a separate newsletter cancellation option, and signing a document from disclosing a private key. Tests include messages with both a description and a demand. Link checks, model weights and thresholds are unchanged.

| Measure | 2.42.0 | 2.42.1 |
|---|---:|---:|
| Development archive flagged | 103/361 | 102/361 |
| Development high or critical | 16/361 | 12/361 |
| Development even positions flagged | 51/180 | 50/180 |
| Additional comparison flagged | 431/2,362 | 431/2,362 |
| Additional high or critical | 25/2,362 | 25/2,362 |
| Simulated phishing detected | 991/1,000 | 991/1,000 |
| Simulated ordinary email flagged | 38/1,000 | 38/1,000 |
| Ordinary SMS flagged | 1/500 | 1/500 |

The original archive shows four fewer high or critical alerts and one fewer overall warning. High and critical alerts are included in the totals. The larger comparison shows **no aggregate improvement**. The results support a narrow correction to how Vigil explains particular requests. They do not establish better overall accuracy on contemporary mail. All 2,781 Android unit tests passed.

## Additional comparison archive

For a separate check, download Apache's [easy_ham](https://spamassassin.apache.org/old/publiccorpus/20030228_easy_ham.tar.bz2) to the same ignored directory as the two archives listed below. Run `tools/message-eval/run.sh --comparison`. This mode requires all three archives. It excludes exact matches with the eligible text of both development archives before scoring all remaining messages. The SHA-256 checks cover the compressed files.

Only aggregate results from this additional archive informed the comparison. The same topics, correspondents or mailing lists can recur across the collections. Exact text matching does not remove all such overlaps. The labels describe spam status, not present-day safety of links.

## Android 2.42.0 compared with cbd4c43

Vigil now checks whether an email address records where a newsletter was sent. It requires publication context and subscription controls, then checks the remaining wording for requests. A technical discussion can contain several references. Both checks reject risky destinations and redirects. Adding the default HTTP scheme to a bare domain alone does not count as a redirect.

| Non-spam messages flagged | Before | 2.42.0 |
|---|---:|---:|
| Apache combined | 110/361 (30.5%) | 103/361 (28.5%) |
| easy_ham_2 | 61/250 | 58/250 |
| hard_ham | 49/111 | 45/111 |
| Even positions across both collections | 53/180 | 51/180 |
| High or critical across both collections | 16/361 | 16/361 |

The net decrease was seven medium warnings. Simulated phishing detections stayed at 991/1,000 and ordinary simulated alerts stayed at 38/1,000. SMS results were unchanged, including one high or critical alert in 500 ordinary texts. The changes affect context rules only. Neither the model weights nor global thresholds changed.

These development results still show frequent warnings on archived mail. The 2003 archive contains old links and cannot predict current inbox performance. The simulated and archive results should be read separately.

## Earlier measured changes

The baseline was commit `123fca6`. A flag means medium, high or critical risk. High and critical alerts are a subset of flags.

| Measure | Before | Updated |
|---|---:|---:|
| Simulated phishing detected | 987/1,000 | 991/1,000 |
| Simulated ordinary messages flagged | 61/1,000 | 38/1,000 |
| Simulated ordinary messages rated high or critical | 7/1,000 | 7/1,000 |
| Simulated phishing detected, even IDs | 494/502 | 495/502 |
| Simulated ordinary messages flagged, even IDs | 33/498 | 24/498 |
| Apache non-spam messages flagged | 113/361 | 110/361 |
| Apache easy_ham_2 flagged | 64/250 | 61/250 |
| Apache hard_ham flagged | 49/111 | 49/111 |
| Apache non-spam messages rated high or critical | 16/361 | 16/361 |
| Apache non-spam messages flagged, even positions | 54/180 | 53/180 |

All four additional detections were in the voicemail and fax category. The three missed overdue invoices stayed unflagged. The stricter payment check requires several pieces of evidence close together. The updated rules still missed nine simulated phishing messages. Neither collection showed a reduction in high or critical false alarms.

The archive flag rate of 30.5% remains a concern. Of the 113 baseline flags, 103 messages included a mailing-list, newsletter or subscription marker. That observation does not establish that any particular marker caused the warning. Most did not qualify for the narrow reply rule. Do not extrapolate the 3.8% simulated figure to real inboxes.

The 53 focused Android tests passed. SMS results were unchanged, including one false alarm in 500 ordinary SMS messages. The neural model and global thresholds were unchanged.

## Why use a second collection?

The [generated benchmark](REPORTED-EMAIL-PATTERNS.md) contains recurring templates. To check different writing, this pass also used email from the [Apache SpamAssassin public corpus](https://spamassassin.apache.org/old/publiccorpus/readme.html). Some messages are newsletters and public discussions. Apache labels these messages non-spam. It does not certify every link as safe. Domain ownership may have changed since 2003. The two collections measure different things and should be reported separately.

## What changed

* A general assessment of ordinary wording could discard a finding about voicemail sign-in. Keep the finding when access to the recording is tied to signing in and a supplied link or immediate response.
* Flag overdue payment instructions that combine a deadline, threatened extra charges and directions to use an unfamiliar or risky link. The combination is consistent with a [public toll report](https://www.bbb.org/scamtracker/lookupscam/889682) and [FTC guidance](https://consumer.ftc.gov/consumer-alerts/2025/01/got-text-about-unpaid-tolls-its-probably-scam). A balance or invoice alone is insufficient.
* Distinguish training topics, scheduling and project notes from sensitive requests. An optional contact on a nonfinancial workplace update must have no link or other action cue.
* A reply containing one low-risk mailing-list management URL and a list footer may qualify for a wording adjustment. Require discussion context and check the remaining text for demands. Keep independent findings about sender, destination or sensitive instructions. A link to a list administration page does not authenticate a sender.

## How to reproduce

Use the [existing evaluation setup](PUBLIC-MESSAGE-CHECK.md). Add [easy_ham_2](https://spamassassin.apache.org/old/publiccorpus/20030228_easy_ham_2.tar.bz2) and [hard_ham](https://spamassassin.apache.org/old/publiccorpus/20030228_hard_ham.tar.bz2) to the ignored `ml/data/external-check/` folder using the original filenames. Use `tools/message-eval/run.sh --archive` for the archive or `tools/message-eval/run.sh --with-archive` for both plus SMS and fictional examples.

The [archive reader](../tools/message-eval/archive_mail.py) checks the file digests, streams the archives locally, skips attachments and never follows links. It joins the subject and visible body, prefers plain text and normalizes whitespace. It keeps distinct messages 30–4,000 characters long, sorts by SHA-256 in each group and takes up to 250. It excludes messages over one MiB. HTML-only messages have no hidden destination data in this check. The Android scanner runs on the JVM without sender authentication, contacts, history or network lookups. No original messages are committed. Copyright remains with the original senders.

These are development measurements. Some messages and aggregate errors informed the changes. Even-numbered positions were excluded from individual text review, but this does not make them an independent population. A prospective, consented and independently labelled sample of current inboxes is needed to estimate customer impact.
