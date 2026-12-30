# Vigil English message models

## Learning on the phone

The Android **Train Vigil** screen accepts direct corrections. Existing exact and similarity matches still work. A separate local logistic classifier derives weighted phrases of two to four words from up to 400 encrypted feedback entries. It learns from the user's labels, never its own automatic verdicts. A later correction replaces an example with the same ordered terms. Forgetting an example invalidates the learned weights. The next evaluation rebuilds them from remaining corrections.

At least five distinct usable examples per class are needed. Two from each class are kept out of training. A phrase must recur in at least three training messages of one class and none of the opposite class to become a candidate rule. Vigil tries two, three and four words in order. It selects the shortest pattern length that correctly covers the training examples. Only then does it check the four reserved examples. It never retries a different length on the basis of those results. The classifier must predict all four reserved examples correctly before activation. These four checks are a deployment safeguard and do not measure real-world accuracy.

The personal classifier can raise an uncertain message to medium review or reduce a lone weak wording finding in a narrowly constrained routine message. It cannot generate critical alerts, modify the signed executable, replace the general ONNX weights, clear a risky link, change payment authorization or trust a sender. The earlier feedback and explicit report mechanisms remain separate. Personal training is local, and imported files, optional sharing and organization reporting have their own existing controls.

## Reading a new email

The scanner checks the available message for requests for secrets and changes to payment instructions, separating advice, contradictory clauses and quoted replies. Plain-text destination extraction now continues past 20,000 characters, with a limit of 150 primary destinations. The email model can read up to 192 distinct overlapping passages per email, up from 48. Longer mail uses selected passages. A separate check scans long current messages in 5,400-character sections with 300 characters of surrounding context on each side. To flag an additional request it requires a matching strong finding in the same passage. This check can raise a review even when the neural model samples a subset. IMAP no longer clips the visible message to 60,000 characters before scanning. The scanner still limits raw input to four million characters and HTML conversion to 400,000 characters. Provider previews, stored excerpts, HTML conversion, attachment handling and model limits still constrain what can be read. The context model's archive figures below predate the subsequent changes to registration explanations, mail history and long-message handling.

When a verified registration notice only suggests deleting the account if the recipient did not register, the explanation identifies that condition. This does not suppress independent evidence of suspicious links or sensitive requests. Only the exact verified email domain `global.metamail.com` gets the new sender recognition. [Meta's phishing guidance](https://es-la.facebook.com/business/news/dont-let-your-business-be-a-victim-protect-your-facebook-account-from-phishing) lists the parent domain and describes malicious requests delivered through legitimate notifications.

## New messages and historical comparisons

Ordinary email and SMS views use a rolling 24-hour window starting no earlier than monitoring or mailbox connection. The new cutoff persists across ordinary app restarts. Older email may still be indexed in encrypted mail memory for comparison. When available, **What changed** describes observations about a new message from the same sender in the same receiving account. A difference in amount, urgency, destination or wording does not prove that the sender is fraudulent.

When mail memory is enabled, Vigil checks new English-language requests for possible follow-ups within 30 days. The receiving account and correspondent address must match. Registration emails can have different subjects. Other requests need a matching subject of at least ten characters after removing reply prefixes. Alert checks examine the latest 250 earlier messages in that account. The assistant uses its bounded comparison history. Messages marked risky are excluded as evidence of continuity.

Only a provider Sent label or Sent folder can support a claim about outgoing mail. Previously stored messages without that information remain readable but cannot supply that claim. Absence of a match does not imply fraud. A matching message does not authenticate a sender, prove a website visit or registration, or lower a risk score. Vigil does not look through browser history.

With mail memory enabled, **Review new email checks** reads local results for currently connected accounts. Only new incoming messages are counted. Up to 12 are displayed with the highest risk first. It does not label the results as correct, train on them, or mark the messages read. New mail is assessed before saving a 3,000-character excerpt and a short encrypted explanation. Historical indexing continues to check only the first 4,000 characters. Earlier saved records may lack explanations. The memory scanner may receive different content or headers from the primary alert scanner and omits server lookups.

The historical archive is retained. Manual checks of pasted or explicitly selected material are still possible. A new notification preview must match before the automatic screen reader can analyze opened mail. SMS conversations are excluded from automatic screen sweeps because they can include undated older texts.

## Android 2.43.0 email specialist

The general model remains revision 2. A second local ONNX model, `mail_context.onnx`, rechecks email when the only evidence is one weak wording finding. It requires a discussion or newsletter cue. It cannot clear strong findings, risky destinations, redirects, structural warnings or separate evidence. Sensitive language and incomplete coverage prevent the adjustment. If loading or scoring fails, Vigil keeps the original result. Sender, authentication and link analysis still apply separately.

The [generator](../tools/message_context_training.py) creates fictional messages. The training set adds 480 ordinary examples and 152 messages with requests to the 3,546 earlier inputs. The [trainer](../tools/retrain_message.py) fine-tunes the final transformer block, pooler and classifier while freezing earlier layers. Neither Apache archive group was supplied to the trainer. The specialist uses the second training pass. The general model and its word list remain unchanged for SMS and all other channels.

Replacing the general model was rejected. The first blended candidate detected 327/350 scams in the neural-only regression set versus 328/350 previously. It also lost one of 24 paired SMS cases in the full scanner. A second experiment with a penalty on changes to previous scores still missed one extra scam in the separate 200-scam neural test. These experiments are not bundled.

### Full scanner results

| Measurement | 2.42.1 | 2.43.0 |
|---|---:|---:|
| Additional non-spam archive flagged | 431/2,362 | 410/2,362 |
| Additional high or critical | 25/2,362 | 25/2,362 |
| Development non-spam archive flagged | 102/361 | 98/361 |
| Development high or critical | 12/361 | 12/361 |
| Simulated phishing detected | 991/1,000 | 991/1,000 |
| Ordinary simulated email flagged | 38/1,000 | 38/1,000 |
| Ordinary SMS flagged | 1/500 | 1/500 |
| Reported SMS flagged in test split | 961/1,241 | 961/1,241 |

The reduction on the larger collection is 0.89 percentage points. Only medium warnings decreased. These are offline JVM measurements of the Android text scanner. The [archive methodology](ARCHIVE-CHECK.md) describes the 2003 messages, duplicate exclusions and limitations. The comparison was used for aggregate evaluation across several candidates. It is not a prospective test of current customer mail. The SMS reports are unverified.

### Reproduction

With the offline kit described below, use a fresh output directory and the unchanged bundled general model.

    python3 tools/retrain_message.py app/src/main/assets/models/message.onnx output --context

Use `output/mail_context.onnx` for the specialist. The separate `output/message.onnx` is an experimental general replacement. The optional `--preserve` flag reproduces the second general replacement experiment. The app ships neither blended candidate. Run the offline scanner using `tools/message-eval/run.sh --with-archive` and `tools/message-eval/run.sh --comparison` with `VIGIL_EVAL_ONNX` unset. To test a different general model without installing it, set that variable to the absolute path of the local candidate.

The specialist SHA-256 is `34978789db67fc74063f9a26cb5bacc476bc6ae504ac70500f8930d28dedf1f9`. The training run used Python 3.12, PyTorch 2.15.0, ONNX 1.24.0, ONNX Runtime 1.32.0 and tokenizers 0.23.3. Hardware and library versions can affect the exact weights.

## Bundled general model revision 2

This revision fine-tunes the last transformer block, pooling layer and classifier. The first five blocks and vocabulary remain frozen. The model still runs locally. Sender history, authentication and link analysis are separate checks.

The training set has 3,546 distinct normalized inputs, including 606 derived from the new fictional email and SMS examples. Some messages contribute both a body and a subject-plus-body example. The other 2,940 inputs replay prior examples. No connected inbox, address book or personal message history was read for training.

The selected checkpoint uses 20% of the second training pass and 80% of the previous weights, with a 0.10 increase to the difference between class logits. The first candidate missed requests buried in longer friendly messages. The selected model passed those checks without changing the app's detection thresholds.

## Comparison

The same Android scanner ran against both ONNX files on the JVM. The two regression suites, gate_messages_3 and gate_messages_4, contain 700 fictional examples across email, SMS, chat, calls and pages.

| Scanner result | Previous | Revision 2 |
|---|---:|---:|
| Scams flagged out of 350 | 308 | 313 |
| Ordinary messages flagged out of 350 | 13 | 13 |
| Ordinary messages rated high risk or above | 4 | 5 |
| Scam emails flagged out of 95 | 92 | 92 |
| Ordinary emails flagged out of 95 | 5 | 5 |
| Scam SMS flagged out of 80 | 69 | 70 |
| Ordinary SMS flagged out of 80 | 0 | 0 |

The neural classifier alone at 0.80 detected 328 of 350 scams, down from 329. It flagged 24 of 350 ordinary messages, down from 25. On another 359 examples from the fresh and world suites, it found 178 of 200 scams and flagged 12 of 159 ordinary messages, compared with 179 and 13 previously. The app also uses other evidence and reads longer messages in segments.

The training script excludes exact normalized matches and shared sequences of six words from the 300 validation messages, the 700 regression examples and the 60 model checks. The regression sets informed the decision to reject earlier candidates. These scores do not estimate live inbox accuracy. Evaluate future versions with new examples, particularly genuine changes in bank details.

## Reproduction

The offline training archive includes the local ml/message/v236 kit, replay data and baseline ONNX. The mobile Git repository excludes the historical training data. From the extracted archive run

    python3 tools/retrain_message.py base.onnx output

The script writes candidates and comparison results into the output directory. It does not install a model, publish an update or access user accounts. The bundled revision prevents previously downloaded revision 2 of the older model from taking precedence. Future signed updates must have a higher revision.

| File | SHA-256 |
|---|---|
| Previous model | 74c0118a09345e6f626deb1398641084bcc8f942b48ff930cb915cb1d04c99f0 |
| Selected model | cc2c2d7ddaf8c637684967ec36effaa622ad50a310aa0cfeb4f2767829b9202e |
