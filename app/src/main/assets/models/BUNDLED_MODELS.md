# Bundled media models

These unmodified weights are distributed under Apache 2.0. See Apache-2.0.txt in this directory. Checks run on the phone. No media is sent to the model publishers. Scores are experimental and cannot establish identity, consent, authenticity or fraud.

| File | Publisher and exact source | SHA-256 |
|---|---|---|
| voice.onnx | [Tamarillo Voice Deepfake Guard Small EN](https://huggingface.co/Tamarillo/voice-deepfake-guard-small-en/blob/0631b13388f8ecc0901fcfcff4ed787dc23bcbce/onnx/model_quantized.onnx) | 742d1cdbda2f74df866a4524d0676326e3172af36b99fab7d7e55023b1ca02c4 |
| vision.onnx | [prithivMLmods Deepfake Detection Exp 02-22](https://huggingface.co/prithivMLmods/Deepfake-Detection-Exp-02-22-ONNX/blob/2f434e94b7851d22589aa49d1f6b0c12b455304c/onnx/model_quantized.onnx) | 5a28be5f56b576f524a8ae3a67e4909b237bdb82b60a71a03d30279e9d283888 |
| face_landmarks_detector.tflite | Google MediaPipe FaceMesh V2, extracted from [Face Landmarker v1](https://storage.googleapis.com/mediapipe-models/face_landmarker/face_landmarker/float16/1/face_landmarker.task) | c7d54204ce0448474c7f3fa9af494787c0965cbdd6f20fc72867e43046bd43d5 |

Speech uses 16 kHz mono samples, mean and variance normalization, a temperature of 1.5206 and synthetic class 0. The model is intended for English. Music, background sounds, speech in other languages, speakerphone echo and compression can all distort the result. A live check starts only on request during a speakerphone call. Three consecutive four-second scores of 0.90 or above trigger a warning. The microphone can capture the local speaker, and some phones provide no microphone samples during calls.

Image input uses 224 × 224 RGB scaled to [-1, 1] in channel-first order. Class 0 indicates suspected manipulation. An image score cannot reliably distinguish ordinary edits from generated content.

The timing check measures mouth opening relative to mouth width and compares it against audio energy at 100 ms intervals over up to 4.8 seconds. It abstains on weak or ambiguous correlations. It does not classify manipulation. A separately imported compatible lip-sync classifier overrides this timing check. The video tab's optional speech model does not affect live calls.
