# Vigil Android detection report

This evaluation compares the English Android scanner at commit 498d2db with its updated request and advice checks. Both versions use the same neural model. The changes affect how Vigil combines nearby instructions, identifies warnings and explains a flagged message.

## Updated scanner

| Channel | Scams detected | Ordinary messages flagged | Correct decisions |
|---|---:|---:|---:|
| SMS | 76/80 (95.0%) | 0/80 (0.0%) | 156/160 (97.5%) |
| Chat | 85/95 (89.5%) | 2/95 (2.1%) | 178/190 (93.7%) |
| Email | 94/95 (98.9%) | 3/95 (3.2%) | 186/190 (97.9%) |
| Call | 44/45 (97.8%) | 2/45 (4.4%) | 87/90 (96.7%) |
| Web page | 31/35 (88.6%) | 2/35 (5.7%) | 64/70 (91.4%) |
| Overall | 330/350 (94.3%) | 9/350 (2.6%) | 671/700 (95.9%) |

High-risk alerts on ordinary messages occurred in 2/350 (0.6%) cases.

## Previous scanner

| Channel | Scams detected | Ordinary messages flagged | Correct decisions |
|---|---:|---:|---:|
| SMS | 70/80 (87.5%) | 0/80 (0.0%) | 150/160 (93.8%) |
| Chat | 78/95 (82.1%) | 3/95 (3.2%) | 170/190 (89.5%) |
| Email | 92/95 (96.8%) | 5/95 (5.3%) | 182/190 (95.8%) |
| Call | 43/45 (95.6%) | 2/45 (4.4%) | 86/90 (95.6%) |
| Web page | 30/35 (85.7%) | 3/35 (8.6%) | 62/70 (88.6%) |
| Overall | 313/350 (89.4%) | 13/350 (3.7%) | 650/700 (92.9%) |

High-risk alerts on ordinary messages occurred in 5/350 (1.4%) cases.

## How to interpret these numbers

The two suites contain 700 fictional examples, split evenly between risky and ordinary messages. An alert or a recommendation to review a message counts as a flag. High-risk alerts are a subset of those flags. Correct decisions include both scams flagged and ordinary messages left unflagged.

The examples were examined during development. These figures measure regression performance on known cases. Actual inboxes have a different mix of legitimate mail and scams. Do not advertise these percentages as production accuracy. The tests ran on the JVM and do not measure live delivery, speech transcription or phone permissions.

## Additional checks

- The 20 paired cases cover similar wording with different requests. The updated scanner distinguished all 40 messages both with a saved contact and with a stranger. The pairs were used for development.
- Both versions flagged the same one of 64 additional ordinary notices for review. Neither raised a high-risk alarm on those notices.
- Advice followed by a request for sensitive information remains actionable. The tests also check forwarded text, unrelated paragraphs, negation and messages describing the sender's own actions.

## Reproduction

Run these commands from the project root. The report generator reads aggregate counts from the test outputs and does not copy message text.

    ./gradlew :app:testDebugUnitTest --tests 'app.vigil.security.ml.ReleaseGateTest' --tests 'app.vigil.security.ml.IntentPairsTest'
    python3 tools/detection_report.py

Each of the two later suites must now detect at least 90% of scam messages, flag no more than 3% of ordinary messages and mark no more than 2% of ordinary messages high risk. These are engineering checks on each whole suite. Small subsets such as a single channel can have higher error rates.

## Before making a commercial claim

Freeze the scanner and evaluate new, independently labelled examples with permission. Keep related threads and senders in the same split. Report detection, false alerts per 1,000 ordinary messages, and how many alerts were correct by channel and language. Track high-risk interruptions separately from quiet review suggestions. Publish sample sizes, evaluation dates and model revisions alongside results.
