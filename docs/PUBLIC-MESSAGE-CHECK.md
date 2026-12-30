# Vigil Android | Checking reported messages

For the subsequent email update, see [Checking routine email alerts](EMAIL-FALSE-ALARMS.md).

## Results at 58ecdd5

The comparison starts at `10e3761`. A flag includes medium, high or critical risk. The neural model and decision thresholds are unchanged. The externally sourced results did not improve.

| Externally sourced messages | Before | Updated |
|---|---:|---:|
| Generated phishing emails flagged | 974/1,000 | 974/1,000 |
| Generated ordinary emails flagged | 106/1,000 | 106/1,000 |
| High or critical alerts on ordinary generated emails | 16/1,000 | 16/1,000 |
| Ordinary UCI texts flagged | 1/500 | 1/500 |
| Public SMS reports flagged, development | 316/414 | 316/414 |
| Public SMS reports flagged, reserved | 961/1,241 | 961/1,241 |

The biggest concern is the 10.6% false-positive rate on generated ordinary email. That includes 18/58 payment acknowledgements, 12/58 renewals and 11/54 maintenance notices. A further 26 phishing emails went unflagged. These are body-only results. The ordinary SMS alert was critical. Review the supporting evidence for those errors before changing thresholds.

Of the reserved public SMS reports, Vigil flagged 255/300 banking, 226/300 delivery, 233/300 government, 214/300 telecom and 33/41 family impersonation reports. There is no verified scam denominator here. Reports can be ambiguous, redacted or incomplete.

### Development examples

Run the evaluation to generate the searchable local page `docs/Vigil-examples.html` with 48 pairs and both channels. This page is generated from fictional messages only. The [latest check](REPORTED-EMAIL-PATTERNS.md) adds 12 further pairs. The second group of 24 pairs is in [transfer.tsv](../tools/message-eval/transfer.tsv).

| Local check | Before | Updated |
|---|---:|---:|
| Risky requests detected, first 12 pairs across two channels | 23/24 | 24/24 |
| Ordinary messages flagged, first 12 pairs across two channels | 2/24 | 0/24 |
| Risky requests detected, additional 24 pairs across two channels | 46/48 | 48/48 |
| Ordinary messages flagged, additional 24 pairs across two channels | 0/48 | 0/48 |
| Payment confirmations flagged, email only | 11/128 | 0/128 |

The initial update still missed a request to pay for medical clearance before final selection. The last revision added selection pressure plus a mobile payment for screening or equipment. This was a correction after inspecting the result, so these pairs cannot be used as an independent test. The final revision was checked against the paired scenarios and focused unit tests. None of the 4,155 external texts contained either mobile money phrase required by that final rule. The final rerun confirmed identical external counts. The broader Android run passed 290 tests before the final rule, and all 11 focused tests passed after it.

## What changed

The scanner connects a stated purpose with the action requested in the same paragraph. Checks use up to three neighboring sentences and exclude quoted replies. A recruitment fee routed through mobile money, for example, has different implications from a notice that uniforms are ready. Vigil also looks for deposits to release task earnings, code relay under a group or payment pretext, linking another device, handover of valuables for protection and urgent purchase disputes routed to a supplied phone number.

The [12 original pairs](../app/src/test/resources/public_patterns.tsv) use fictional details. Each line has a reason, an ordinary message and a risky request. These are development checks, run in email and SMS mode. The [payment tests](../app/src/test/kotlin/app/vigil/security/ml/PublicReportsTest.kt) combine eight confirmations, four greetings and four endings. The confirmation and check-in exceptions require a complete short message with no detected URL or structural warning. A second instruction invalidates the exception. No sender is authenticated by these checks.

## Research notes

| Context | Public guidance | Question for Vigil |
|---|---|---|
| Recruitment | [Ghana CSA recruitment fraud](https://www.csa.gov.gh/cert-gh-alert40.php), [advance fees](https://www.csa.gov.gh/cert-gh-alert23.php) | Is the applicant being asked to pay before joining? |
| Account takeover | [Ghana CSA WhatsApp alerts](https://www.csa.gov.gh/cert-gh-alert27.php), [FBI impersonation warning](https://www.ic3.gov/PSA/2025/PSA251219) | Who gets access if the recipient sends the code or links a device? |
| Work offers | [US FTC task scams](https://consumer.ftc.gov/consumer-alerts/2025/08/how-spot-avoid-task-scams) | Must the worker deposit personal funds to receive earnings? |
| Unexpected charge | [Australian Scamwatch purchase callbacks](https://www.scamwatch.gov.au/about-us/news-and-alerts/scam-alert-fake-purchase-callback-scams) | Does the message supply the number to dispute a charge and press for immediate action? |
| Official impersonation | [Singapore ScamShield government impersonation](https://www.scamshield.gov.sg/i-want-protection-from-scams/learn-to-recognise-scams/government-officials-impersonation-scams/) | Is someone collecting valuables under the guise of protection? |
| Delivery, tax and road fees | [FTC unexpected texts](https://consumer.ftc.gov/consumer-alerts/2025/04/unexpected-text-scam), [FTC toll notices](https://consumer.ftc.gov/consumer-alerts/2025/01/got-text-about-unpaid-tolls-its-probably-scam), [Canada Revenue Agency](https://www.canada.ca/en/revenue-agency/corporate/scams-fraud/recognize-scam.html) | Distinguish a status report from an instruction to submit financial details. These topics informed evaluation only. |

## How to reproduce

Use Python 3.10+, JDK 17 and a provisioned Android build with Gradle dependencies cached. Save the following files under the ignored directory `ml/data/external-check/` and run `tools/message-eval/run.sh` from the repository. The script checks SHA-256 digests, uses the app's local model on the JVM and prints aggregate counts. No remote AI, inbox, real message headers, link visits or handset are involved. Keep the raw data local. Public posts may include private details or unsafe links.

* Save the [IMC 2025 CSV](https://raw.githubusercontent.com/reportsmishing/Smishing-Dataset-IMC25/main/dataset/final_dataset_output.csv) as `reports.csv`. Sharad Agarwal, Antonis Papasavva, Guillermo Suarez-Tangil and Marie Vasek, [Fishing for Smishing](https://github.com/reportsmishing/Smishing-Dataset-IMC25/blob/main/README.md). Of 22,078 English rows, select five categories and lengths 12–1,200. Normalize whitespace, group similar messages using a hash with numbers and URL-like strings masked, then score the original cleaned text of up to 400 groups per category. Every fourth group was available for development. The remaining groups were reserved for this comparison. Different reports can still describe the same campaign.
* Save the [UCI archive](https://archive.ics.uci.edu/static/public/228/sms+spam+collection.zip) as `uci.zip`. Tiago Almeida and José Hidalgo, [SMS Spam Collection](https://archive.ics.uci.edu/dataset/228/sms+spam+collection). Take the first 500 distinct whitespace-normalized ordinary messages in SHA-256 order. Ignore spam labels because spam and fraud are different.
* Download `Phishing_validation_emails_v4.csv` and `phishing_v4_metadata.csv` from [Zenodo v4](https://zenodo.org/records/25444729), Radoslav Miltchev, Dimitar Rangelov and Evgeni Genchev. Read only the unmasked text for scoring. Use metadata for group totals. All emails are synthetic and template variants are correlated. URL presence is balanced across classes. Exclude older releases with uncertain provenance.

The SMS collections have [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/) attribution terms. Both SMS sources appear in historical Vigil data preparation, so prior exposure is possible. User reports can include legitimate notifications. Flagging more reports does not necessarily improve accuracy. The generated emails provide a separate stress test. Aggregate baseline results guided the development of additional local controls. A prospective test on independently adjudicated mail and SMS is still needed before making commercial accuracy claims.
