# Direct and Galaxy editions only (see app/build.gradle.kts). These rules keep whole classes whether or not anything uses
# them, so in the Google Play edition they would leave code of left-out features in the file.

# Android entry points
-keep public class * extends android.app.Activity
-keep public class * extends android.app.Service
-keep public class * extends android.content.BroadcastReceiver
-keep public class * extends android.content.ContentProvider
-keep public class * extends android.app.Application
-keep public class * extends android.net.VpnService
-keep public class * extends android.service.autofill.AutofillService
-keep public class * extends android.accessibilityservice.AccessibilityService
-keep public class * extends android.service.notification.NotificationListenerService
-keep public class * extends android.app.admin.DeviceAdminReceiver

# Shizuku (remote help without Accessibility): newProcess is called by reflection
-keep class rikka.shizuku.** { *; }
-keep class moe.shizuku.server.** { *; }
