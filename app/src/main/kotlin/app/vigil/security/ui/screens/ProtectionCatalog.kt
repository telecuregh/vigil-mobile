package app.vigil.security.ui.screens

import app.vigil.security.edition.Edition

internal data class ProtectionCenter(val title: String, val tools: List<Pair<String, String>>)
internal val protectionCenters = listOf(
    ProtectionCenter("Scam Shield", listOf("Caller ID" to "callerid", "Call and SMS screening" to "screening", "Email protection" to "email", "Link scanner" to "links", "Trusted payees" to "payment", "Subscriptions" to "subscriptions")),
    ProtectionCenter("AI Shield", listOf(
        "Media analysis" to "deepfake_shield",
        "Voice-clone scam precautions" to "deepfake",
        "AI Security Gateway" to "ai_gateway"
    )),
    ProtectionCenter("Internet Shield", listOf("Live traffic" to "live_traffic", "VPN / DNS Guard" to "vpn", "Secure browser" to "browser", "Threat intelligence" to "threat_intel")),
    ProtectionCenter("Identity Shield", listOf("Identity protection" to "identity", "Data broker removal" to "brokers", "Ad privacy" to "ad_privacy", "App privacy notices" to "app_notices", "Privacy activity" to "privacy_activity", "Breach monitor" to "breach", "Hacked companies" to "hacked_sites", "Safe to share" to "safe_share", "Secure vault" to "vault_manager", "App lock" to "applock")),
    ProtectionCenter("Family Shield", listOfNotNull(if (Edition.FULL) "Family location" to "family_location" else "Family" to "family", if (Edition.FULL) "Caregiver" to "caregiver" else null, "Parental controls" to "parental", "Family code word" to "codeword", "SOS" to "sos", "Motion safety" to "motion")),
    ProtectionCenter("Ask ShieldLark", listOfNotNull("ShieldLark Personal AI" to "assistant", if (Edition.FULL) "Texts ShieldLark sent" to "outbox" else null, "Knowledge updates" to "knowledge")),
    ProtectionCenter("Operations Center", listOf(
        "ShieldLark Detective" to "detective", "Attack stories" to "incidents", "Change Watch" to "baseline", "Protection watch" to "guardian", "Evidence Center" to "evidence",
        "Threat intelligence" to "threat_intel", "AI Security Gateway" to "ai_gateway",
        "Trusted payees" to "payment"
    )),
    ProtectionCenter("Advanced Protection", listOfNotNull(
        "Threat Radar (Wi-Fi and Bluetooth)" to "threat_radar", "Cell Guard" to "cell_guard",
        "Cell Guard Pro" to "cell_guard_pro", "Tracker checks" to "followed", "Tracker map" to "tracker_map",
        "Satellite map" to "map", "Drone Watch" to "drone_watch", "Receipt verifier" to "receipt",
        "Scam intelligence" to "scam_intel", "File scanner" to "filescan", "Check installed apps" to "app_check", "Ransomware Guard" to "ransomware",
        "Honeypot sensors" to "honeypot", "Home Guardian" to "iot", "Behavioral authentication" to "behavioral",
        "Driving safety" to "driving", "Remote help" to "remotehelp", "Privacy dashboard" to "privacy",
        "Voice-clone scam precautions" to "deepfake", if (Edition.FULL) "Organization" to "org" else null, "Wear OS and settings" to "more"
    )),
)
