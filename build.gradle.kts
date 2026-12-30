// R8 has to be at least as new as the newest Kotlin in the app, or it cannot read that Kotlin's metadata when it shrinks a
// release build. The LiteRT-LM library is built with Kotlin 2.4 and brings its 2.4 standard library; that needs
// R8 9.1.29 or later (https://developer.android.com/build/kotlin-support). AGP 8.7.3 alone brings R8 8.7.
buildscript {
    repositories { google() }
    dependencies { classpath("com.android.tools:r8:9.1.57") }
}
plugins {
    id("com.android.application") version "8.7.3" apply false
    id("org.jetbrains.kotlin.android") version "2.3.21" apply false
    id("org.jetbrains.kotlin.plugin.compose") version "2.3.21" apply false
    id("org.jetbrains.kotlin.plugin.serialization") version "2.3.21" apply false
}
