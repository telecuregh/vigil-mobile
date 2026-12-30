# Optional lip-sync and synthetic-voice models

Vigil includes an English synthetic speech classifier and a mouth movement timing check. The following TFLite models are optional overrides for video analysis. See BUNDLED_MODELS.md for defaults.

Install either by putting the files in `app/src/main/assets/models/`, or from the Video tab: **Add lip-sync model** /
**Add voice model**. The same button accepts the model (`.tflite`) or its settings file (`.json`); add both. Everything
runs on the phone.

## Lip-sync model: `lipsync_av.tflite` + `lipsync_av.json`

A SyncNet / Wav2Lip-detector style audio-visual classifier, converted to TensorFlow Lite with **two inputs**:

| Input | Shape | Type |
|---|---|---|
| mouth crops | `[1, T, H, W, C]` (C = 1 gray or 3 RGB) | float32 or uint8 |
| sound | `[1, N]` raw samples, or `[1, F, M]` log-mel (`[1, M, F]` with `"mel_layout": "mf"`) | float32 |

Inputs are told apart by rank (4 or 5 = picture, 2 or 3 = sound), so the order inside the file doesn't matter.
Output: one value or class scores, probability or logit.

Vigil picks 6 moments spread across the video where a face is found, cuts `T` frames at `fps` from each, crops the
lower face, and gives the model the sound that covers the same moment (centered on it). It reports the average and the
moments rated 0.5 or higher.

`lipsync_av.json` (all fields optional):

```json
{
  "fps": 25,
  "crop": [0.15, 0.55, 0.85, 1.05],
  "scale": 255, "mean": 0.0, "std": 1.0,
  "sample_rate": 16000,
  "audio_mean": 0.0, "audio_std": 1.0,
  "n_fft": 512, "win": 400, "hop": 160, "fmin": 0, "fmax": 8000,
  "mel_layout": "fm",
  "output": "fake_prob",
  "fake_index": 1
}
```

- `crop`: left, top, right, bottom of the mouth area as fractions of the detected face box (face box = eyes-based, about the width of the face).
- Pictures are fed as `(value / scale - mean) / std`. Gray is `0.299 R + 0.587 G + 0.114 B`.
- `output`: `"fake_prob"` (default: high = fake / out of sync) or `"sync_prob"` (high = in sync; Vigil flips it).
- Mel settings are used only when the sound input is `[1, F, M]`. Values are natural-log mel power, then `(x - audio_mean) / audio_std`. `M` and `F` come from the model's input shape.

## Synthetic-voice model: `audio_spoof.tflite` + `audio_spoof.json`

An anti-spoofing / synthetic-speech classifier with **one audio input and no picture input**: `[1, N]` raw samples or
`[1, F, M]` log-mel. Same settings file fields as above (only the audio ones apply). Vigil decodes up to the first two
minutes of the sound track to mono at `sample_rate`, slides up to 12 windows of the model's length across it, skips
near-silent stretches, and reports the average and the stretches rated 0.5 or higher.

## Notes

- A model with the wrong inputs is rejected on import (lip-sync needs both a picture and a sound input; the voice model must have no picture input).
- Models are only as good as their training data. Cloned voices and lip-synced fakes from tools the model never saw can score as real. Treat every result as one more reason to check by calling the person on a number you already have.
- PyTorch models need converting first (for example with Google's `ai-edge-torch`), with the input shapes fixed to the ones above.
