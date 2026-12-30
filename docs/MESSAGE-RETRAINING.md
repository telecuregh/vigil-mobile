# Vigil English message model, bundled revision 2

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
