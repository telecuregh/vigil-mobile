# Optional AI image / face-swap classifier

Vigil ships a quantized ONNX classifier. This file describes the optional TFLite override. When `deepfake_image.tflite` is present, every picture and sampled video frame also gets
an on-device probability. Without it, Deepfake Shield uses file labels, file-layout hints and face-consistency hints only.

Install by placing the file in `app/src/main/assets/models/`, or from the app with `DeepfakeModel.importModel`.

Accepted model: TensorFlow Lite, one input `[1, H, W, 3]` (float32 or uint8, RGB), one output:
- `[1, 1]`: probability (or logit) that the picture is AI-made / fake, or
- `[1, N]`: class scores; index `fake_index` (default 1) is "fake".

Optional `deepfake_image.json` next to it (all fields optional):
`{"scale": 255, "mean": [0.485, 0.456, 0.406], "std": [0.229, 0.224, 0.225], "fake_index": 1}`
Pixels are fed as `(value / scale - mean) / std`. Default: `/255`, mean 0, std 1.

For lip-sync and synthetic-voice models (video tab), see `LIPSYNC_AUDIO_MODELS.md`.
