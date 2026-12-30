# Dataset attribution

Vigil's on-device models were trained with the following public datasets. Licences are respected as noted.

* **IMC'25 Smishing Dataset** — Sharad Agarwal, Antonis Papasavva, Guillermo Suarez-Tangil, Marie Vasek.
  "Fishing for Smishing: Understanding SMS Phishing Infrastructure and Strategies by Mining Public User Reports",
  ACM Internet Measurement Conference 2025. https://github.com/reportsmishing/Smishing-Dataset-IMC25 — CC-BY-4.0. (training)
* **SMS Spam Collection** — Tiago A. Almeida, José María Gómez Hidalgo. UCI Machine Learning Repository — CC-BY-4.0. (training)
* **Enron Spam** — V. Metsis, I. Androutsopoulos, G. Paliouras, "Spam Filtering with Naive Bayes – Which Naive Bayes?", CEAS 2006; CSV mirror by M. Wiechmann. (training)
* **PDD phishing / legitimate URL lists** — https://github.com/ebubekirbbr/pdd (training)
* **phishing_pot** — Rodrigo Peixoto, https://github.com/rf-peixoto/phishing_pot — CC-BY-NC-4.0.
  **Used for evaluation only**; no model weights were derived from it.

Scam-pattern templates follow public taxonomies from FTC, FBI IC3, Europol, Action Fraud UK, ACCC Scamwatch, NCSC and regional CERTs.

- AdAway default blocklist, Kicelo, Dominik Schuermann and contributors, CC BY 3.0, https://github.com/AdAway/adaway.github.io
- Parental site lists: see app/src/main/assets/parental/CREDITS.txt
- Public Suffix List (assets/autofill), MPL 2.0, https://publicsuffix.org
- Browser list for passkeys and autofill: see app/src/main/assets/passkey/NOTICE.txt
- Data broker pages and addresses: California Privacy Protection Agency, Data Broker Registry 2026 (public record), https://cppa.ca.gov/data_broker_registry/, read December 20, 2026
- Stalkerware Indicators of Compromise, Echap (Julien Voisin, Tek and contributors), CC BY 4.0, https://github.com/AssoEchap/stalkerware-indicators (changes: app/src/main/assets/stalkerware/CREDIT.txt)
- Fingerprints of harmful Android apps, ESET malware-ioc, BSD 2-Clause, https://github.com/eset/malware-ioc (changes and license text: app/src/main/assets/malware/NOTICE.txt)

## On-device AI and camera reading (2.5.0)
- Google Gemma 4 E2B, LiteRT-LM build from huggingface.co/litert-community/gemma-4-E2B-it-litert-lm. Apache License 2.0. Downloaded on request, not inside the app.
- Alibaba Qwen 3 0.6B, LiteRT-LM build from huggingface.co/litert-community/Qwen3-0.6B. Apache License 2.0. Downloaded on request.
- Google LiteRT-LM Android library (com.google.ai.edge.litertlm:litertlm-android:0.19.1). Apache License 2.0.
- Google ML Kit text recognition (com.google.mlkit:text-recognition:16.0.1). ML Kit Terms of Service: https://developers.google.com/ml-kit/terms

## Natural voice (2.7.0, not in the Google Play edition)
Full notice and license texts are inside the app: app/src/neural/assets/voice/.
- sherpa-onnx 2.0.4 (k2-fsa, Xiaomi Corporation), Apache License 2.0, with ONNX Runtime 1.28.2 (MIT) built in.
- Kokoro-82M voice model (hexgrad), Apache License 2.0. Downloaded on request. Training audio includes Koniwa (CC BY 3.0) and SIWIS (CC BY 4.0).
- Apache Commons Compress 1.27.1, Apache License 2.0.

## Email phishing rules (2.14.3)

The identity checks in `email/EmailIdentity.kt` were designed from and measured on the Nazario phishing corpus by Jose Nazario
(https://monkey.org/~jose/phishing/), CC BY 4.0, messages of 2020 to 2025. No message of it is in the app or in this repository.
False alarms were measured on the ham sets of the SpamAssassin public corpus (https://spamassassin.apache.org/old/publiccorpus/),
which are not included either.

## Message model (2.15.0)

`message.onnx` is based on XtremeDistil (Microsoft, MIT) and trained on: Nazario phishing corpus (Jose Nazario, CC BY 4.0); Scam Shield
(rasheq, CC BY 4.0) with "Fishing for Smishing" (Agarwal, Papasavva, Suarez-Tangil, Vasek, IMC 2025, CC BY 4.0), SMS Phishing Dataset
(Mishra, Soni, CC BY 4.0), "On SMS Phishing Tactics and Infrastructure" (Nahapetyan et al., MIT) and Enron-Spam (Metsis et al.);
Phishing Email Curated Datasets (Champa, Rabbi, Zibran, Zenodo 8339691, CC BY 4.0); BothBosu scam conversations (Apache 2.0);
VISHGUARD (Yazidi et al., CC BY 4.0), as published in Zenodo 23214817; Robocall Audio Dataset (Prasad, Reaves, NC State);
HarperValleyBank (Wu et al., CC BY 4.0); Taskmaster-1 (Google, CC BY 4.0); ABCD (ASAPP, MIT); news from the IRS and CFPB.
None of these texts is in the app. Details: `ml/message/README.md`.

## "Hey Vigil" (2.16.0)

`app/src/neural/assets/wake/` is the English keyword spotting model `sherpa-onnx-kws-zipformer-gigaspeech-3.3M-2024-01-01` from the
k2-fsa / sherpa-onnx project (Apache License 2.0), unchanged. The list of words it listens for is Vigil's own. It was measured with
synthetic voices and with LibriSpeech (Panayotov et al., CC BY 4.0), which is not included.

## Vigil's ears (2.17.0)

Speech is turned into words by "Kroko" (English, 2025-08-06) by Banafo, https://huggingface.co/Banafo/Kroko-ASR, CC BY-SA 4.0, in the
form published by k2-fsa / sherpa-onnx. The build fetches it, checks its SHA-256 and puts it in the app unchanged, with this notice in
`app/src/neural/assets/ears/NOTICE.txt`. The echo canceller is Vigil's own code after the published method of the partitioned block
frequency domain Kalman filter (Enzner and Vary 2006; Kuech, Mabande and Enzner 2014).

## Hacked companies (2.40.0)

Part of the list of hacked companies in Vigil's signed knowledge updates comes from the public breach list of Have I Been Pwned (Troy
Hunt), https://haveibeenpwned.com, CC BY 4.0, https://creativecommons.org/licenses/by/4.0/. Changes: only verified entries with a
company website are proposed, a person at Vigil approves each one, descriptions are shortened and the kinds of data are grouped. Each
entry names the source and links to its page there. The server reads https://haveibeenpwned.com/api/v3/breaches; no email address,
password or person is ever looked up for this. `server/public/public_suffix_list.dat` is the same unchanged Public Suffix List as in the app.
