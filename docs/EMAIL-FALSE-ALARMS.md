# Checking routine email alerts

## Results on 2,000 simulated emails

| Measure | Before | Updated |
|---|---:|---:|
| Ordinary email flagged | 106/1,000 (10.6%) | 69/1,000 (6.9%) |
| Ordinary email flagged high or critical | 16/1,000 | 16/1,000 |
| Phishing detected | 974/1,000 | 974/1,000 |
| Development half, ordinary flagged | 50/502 | 33/502 |
| Reserved half, ordinary flagged | 56/498 | 36/498 |
| Development half, phishing detected | 487/498 | 487/498 |
| Reserved half, phishing detected | 487/502 | 487/502 |

This removed 37 medium alerts, a 3.7 percentage point drop in false positives. It left all 16 high or critical false alarms and 26 phishing misses unresolved. The largest changes were maintenance notices (11 to 3), password policies (7 to 0), payment acknowledgements (18 to 11) and security training (12 to 5). The network links in these messages were never opened.

## What triggered the alerts

The baseline at `58ecdd5` raised 106 alerts on 1,000 ordinary messages. In the scanner's displayed proof IDs, 96 had only wording, six had a link, three had a purchase callback and one had both a link and wording. These IDs omit supporting signs such as pressure or an unfamiliar link. The new rule checks the full evidence list, including those signs.

## Safeguards

A payment receipt, maintenance notice, training message or workplace update can sound alarming. The new rule looks for related details such as a completed payment and a record in billing. It applies only to short email text. It requires a wording finding, and the only additional sign it tolerates is a generic salutation or departmental signature on mail without links.

The check keeps warnings for sender failures, risky destinations, redirects, urgent demands, supplied telephone numbers, sensitive actions and other independent evidence. A single low-risk informational link can qualify. A low URL score cannot prove who controls the destination. A routine message label does not verify that a payment occurred.

The [FTC explanation of fake renewals](https://consumer.ftc.gov/consumer-alerts/2022/10/how-recognize-fake-geek-squad-renewal-scam) describes how a charge notice can lead to a fraudulent phone call. [Google's email authentication guidance](https://support.google.com/mail/answer/180707) describes the limits of sender checks. The tests exercise forged senders, high-risk links, routine notices followed by a code request, and the inbox scanner with a subject and From field.

## Method

The [data and runner instructions](PUBLIC-MESSAGE-CHECK.md) describe the [Zenodo v4 benchmark](https://zenodo.org/records/25444729). Run `tools/message-eval/run.sh --email-only` to reproduce the counts. The scorer reads synthetic English email bodies offline, without mailbox history, authentication results or live links. A medium, high or critical warning counts as a flag.

Odd record IDs supplied development examples. Even IDs were reserved from individual message inspection in this pass. Both halves come from the same generator, share templates and were measured in earlier runs. This comparison measures regression on those templates. A separate, consented mailbox evaluation is still needed before forecasting customer alert rates.
