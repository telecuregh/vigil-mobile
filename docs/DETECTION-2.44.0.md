# Vigil Android 2.44.0 detection check

**The main remaining problems are unnecessary warnings on long legitimate emails and misses among reported text messages.** The tests do not support a single accuracy claim for customers. They cover specific collections and four pictures on a virtual phone.

## Email and text results

A flag means medium, high or critical. High and critical count as alarms. The offline text scanner runs with the bundled models. It cannot use account history or sender authentication in these comparisons. A developer test can flag a message without a user seeing an alarm.

| Collection | Flagged | High or critical false alarms |
|---|---:|---:|
| Simulated phishing | 991 of 1,000 (99.1%) | — |
| Simulated ordinary email | 38 of 1,000 (3.8%) | 7 |
| Shorter non-spam email from 2003 | 98 of 361 (27.1%) | 12 |
| Longer non-spam email from 2003 | 39 of 93 (41.9%) | 7 |
| Fictional email categories requiring review | 20 of 20 | — |
| Routine fictional email categories | 0 of 200 | 0 |
| Ordinary SMS | 1 of 500 (0.2%) | 1 |
| Reported SMS, test split | 961 of 1,241 (77.4%) | Unknown |
| International text examples marked risky | 163 of 166 | — |
| International text examples marked routine | 0 of 107 | 0 |

Of nine missed simulated phishing messages, three involved overdue invoices, two voicemail, two job offers, one shared document and one unexpected charge. Receipts, payment confirmations and shared folders accounted for 20 of the 38 simulated ordinary email flags.

The test split of unverified SMS reports produced 255 flags in 300 banking reports, 226 in 300 delivery reports, 233 in 300 government reports, 214 in 300 telecom reports and 33 in 41 family impersonation reports. Reports are not confirmed fraud. The 414 development reports are separate.

The four existing release tests use 680 fictional scams and 680 fictional ordinary messages. Vigil flagged 648 scams, including 465 at high risk or above. It missed 32 and flagged 15 legitimate messages, including three at high risk or above. Misses included investment, marketplace and impersonation scenarios. These are regression tests that have been seen during development.

## Virtual phone

The signed APK upgraded from 2.43.1 to 2.44.0 on the temporary Android 15 emulator. The emulator's System UI briefly stopped responding during startup. No Vigil crash or application-not-responding event appeared in the checked logs.

| Input selected in Look at this | Observed result |
|---|---|
| Library meeting notice | Read the notice with no warning |
| Urgent request for gift cards and codes | Warned about gift-card payment |
| Menu QR pointing to example.org | Displayed the destination without opening it |
| QR containing a password and verification code request | Warned about sharing secrets |

The [fixture generator](../tools/message-eval/VisualFixtures.java) renders synthetic text and QR codes using Java and ZXing. These checks cover saved images, not the camera, paid live AI, audio, deepfakes or challenging lighting. No real mailbox or contacts were used. After the upgrade the training screen retained nine examples. Adding a tenth activated six two-word patterns after four validation checks. A separate automated test selected three-word patterns when pairs could not distinguish the labels.

## Reproduction and limits

Run `tools/message-eval/run.sh --broad` with the [local test datasets](PUBLIC-MESSAGE-CHECK.md) and [archives](ARCHIVE-CHECK.md), including the original easy_ham archive. See the [aggregate JSON](message-evaluation-2.44.0.json) for the 5,406 evaluations. These include development cases and some messages tested in multiple channels. They are not 5,406 independent samples. The category input was rerun with the 20 “Needs review” entries labeled separately from routine mail. The release tests and phone checks are separate.

The additional long archive group uses distinct messages from easy_ham with 4,001–12,000 normalized characters, excluding exact matches in both development archives. Old links and text-only extraction limit comparisons with today's mail. Real delivery checks may reach a different conclusion. The synthetic long-message tests also check requests past 60,000 characters, quoted replies, and compound warnings. The [reading limits](MESSAGE-RETRAINING.md) still apply.
