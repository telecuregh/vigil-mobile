# ============================================================================
# Vigil R8 rules — names are obfuscated, but nothing that relies on reflection,
# generated serializers, or Kotlin metadata is stripped (those broke release builds).
# ============================================================================

# Android entry points: the manifest's own components are kept by the rules Android's build tools make from it.
# The blanket rules for the full editions are in proguard-components.pro.
-keep public class * extends androidx.work.ListenableWorker { public <init>(...); }

# Kotlin: reflection and metadata must survive (Compose, coroutines, serialization rely on it)
-keep class kotlin.Metadata { *; }
-keepattributes Signature, InnerClasses, EnclosingMethod, RuntimeVisibleAnnotations, RuntimeVisibleParameterAnnotations, AnnotationDefault, *Annotation*
-renamesourcefileattribute SourceFile
-dontwarn kotlin.**
-dontwarn kotlinx.**

# kotlinx.serialization (official rule set) — all @Serializable app classes
-dontnote kotlinx.serialization.**
-keepclassmembers class kotlinx.serialization.json.** { *** Companion; }
-keepclasseswithmembers class kotlinx.serialization.json.** { kotlinx.serialization.KSerializer serializer(...); }
-keep,includedescriptorclasses class app.vigil.security.**$$serializer { *; }
-keepclassmembers class app.vigil.security.** { *** Companion; }
-keepclasseswithmembers class app.vigil.security.** { kotlinx.serialization.KSerializer serializer(...); }
-keepclassmembers @kotlinx.serialization.Serializable class app.vigil.security.** { *; }

# Stored records and event mapping use enum names (kind.name, valueOf), so the names must be the same in every release.
-keepclassmembers enum app.vigil.security.** { *; }

# Build-time constants read by name
-keep class app.vigil.security.BuildConfig { *; }

# Enterprise policy JSON (OrgPolicy etc.) is read field-by-field, so keep its field NAMES — but not the
# class/method names. The license logic (Licensing, Tier, Feature, parse/verify) is deliberately NOT kept,
# so R8 renames it: a cracker can't just search the APK for "Licensing.has" or "parse" to patch the check.
-keepclassmembers class app.vigil.security.enterprise.** { <fields>; }

# Crypto
-dontwarn org.bouncycastle.**
-keep class org.bouncycastle.** { *; }

# Barcode / camera
-keep class com.journeyapps.barcodescanner.** { *; }
-keep class com.google.zxing.** { *; }

# Strip verbose logging only (safe)
-assumenosideeffects class android.util.Log {
    public static int v(...);
    public static int d(...);
    public static int i(...);
}

# Encrypted storage (security-crypto / Tink)
-dontwarn com.google.errorprone.annotations.**
-dontwarn javax.annotation.**
-dontwarn com.google.crypto.tink.**

# IMAP email (JavaMail for Android)
-keep class com.sun.mail.** { *; }
-keep class javax.mail.** { *; }
-keep class javax.activation.** { *; }
-dontwarn com.sun.mail.**
-dontwarn javax.mail.**
-dontwarn javax.activation.**
-dontwarn java.awt.**
-dontwarn javax.security.sasl.**

-dontwarn rikka.shizuku.**

# MediaPipe LLM inference (on-device Ask Vigil): JNI + protobuf-lite reflection
-keep class com.google.mediapipe.** { *; }
-dontwarn com.google.mediapipe.**
# LiteRT-LM's native code looks up its Kotlin classes by name, and tool descriptions are read with Gson.
-keep class com.google.ai.edge.litertlm.** { *; }
-dontwarn com.google.ai.edge.litertlm.**
-keep class * extends com.google.protobuf.GeneratedMessageLite { *; }
-dontwarn com.google.protobuf.**

# sherpa-onnx (natural voice): the native code finds these classes, their fields and methods by name.
-keep class com.k2fsa.sherpa.onnx.** { *; }
-dontwarn com.k2fsa.sherpa.onnx.**
# commons-compress: only tar and bzip2 are used; its other formats refer to libraries that are not here.
-dontwarn org.apache.commons.compress.**
-dontwarn org.apache.commons.lang3.**

# ONNX Runtime (voice and picture models): its native code finds the Java classes, fields and constructors by name. When
# they are renamed or removed, the process aborts in native code, which no handler in the app can catch.
-keep class ai.onnxruntime.** { *; }
-dontwarn ai.onnxruntime.**
# LiteRT / TensorFlow Lite: the same, for the image classifier.
-keep class org.tensorflow.lite.** { *; }
-keep class com.google.ai.edge.litert.** { *; }
-dontwarn org.tensorflow.lite.**
