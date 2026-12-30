package app.vigil.security.radar

import app.vigil.security.radar.BluetoothTracker.TrackerType

/** Groups for nearby Bluetooth devices, so the lists can be filtered and sorted into the right place. */
enum class DeviceKind(val label: String) {
    TRACKER("Trackers"), PHONE("Phones & tablets"), COMPUTER("Computers"), AUDIO("Headphones & speakers"),
    WEARABLE("Watches & fitness"), TV("TV, media & gaming"), HOME("Home & smart devices"), CAR("Cars"), BEACON("Beacons"), OTHER("Other")
}

object DeviceKinds {
    /**
     * Ordered: the first group whose words appear wins, so "Galaxy Buds" is headphones (not a phone), "Pixel Watch" a watch,
     * "Surface Headphones" headphones and "Galaxy Book" a computer. Whole words only ("Carla's iPhone" is not a car).
     */
    private val RULES: List<Pair<DeviceKind, Regex>> = listOf(
        DeviceKind.TRACKER to Regex("""\b(air ?tags?|smart ?tags?|tile|chipolo|pebblebee|trackers?|tracker tag|tracking tag|find my (tag|device)|item finder|key finder)(?![a-z])"""),
        DeviceKind.CAR to Regex("""\b(car|cars|car ?kit|vehicle|carplay|android auto|obd|obd2|obdii|tesla|ford|toyota|honda|chevrolet|chevy|nissan|hyundai|kia|bmw|mercedes|audi|volkswagen|subaru|mazda|lexus|jeep|uconnect|entune)(?![a-z])"""),
        DeviceKind.AUDIO to Regex("""\b(airpods|beats|buds|earbuds?|ear ?phones?|head ?phones?|headset|speakers?|soundbar|soundlink|soundcore|jbl|bose|sennheiser|jabra|skullcandy|marshall|sonos|wh-\w+|wf-\w+|audio)(?![a-z])"""),
        DeviceKind.WEARABLE to Regex("""\b(watch|fitbit|garmin|whoop|oura|amazfit|mi band|smart ?band|band \d|fitness|heart rate|cycling|running|blood pressure|glucose|pulse oximeter|thermometer|scale)(?![a-z])"""),
        DeviceKind.TV to Regex("""\b(tv|television|fire ?tv|roku|chromecast|apple tv|shield|projector|xbox|playstation|ps[345]|dualsense|dualshock|nintendo|joy-?con|controller|gamepad|media player)(?![a-z])"""),
        DeviceKind.HOME to Regex("""\b(bulbs?|lamp|lights?|plug|outlet|lock|thermostat|nest|echo|alexa|homepod|hue|sensor|camera|doorbell|printer|vacuum|roomba|purifier|humidifier|blinds|smart home|switchbot|govee|wyze|ring|kettle|toothbrush)(?![a-z])"""),
        DeviceKind.COMPUTER to Regex("""\b(mac|macbook|imac|mac ?mini|mac ?studio|mac ?pro|windows|surface|laptop|desktop|notebook|chromebook|thinkpad|galaxy ?book|computer|pc|linux|ubuntu|keyboard|mouse|trackpad|stylus)(?![a-z])"""),
        DeviceKind.PHONE to Regex("""\b(phone|phones|iphone|ipad|tablet|galaxy|pixel|android|oneplus|xiaomi|redmi|poco|motorola|moto|nokia|oppo|vivo|realme|huawei|honor|zte)(?![a-z])"""),
        DeviceKind.BEACON to Regex("""\b(beacon|eddystone|ibeacon)(?![a-z])"""),
    )

    fun of(d: BluetoothTracker.TrackedDevice): DeviceKind = of(d.type, d.identity?.kind, d.identity?.title, d.name)

    fun of(type: TrackerType, kind: String?, title: String?, name: String?): DeviceKind {
        when (type) {
            TrackerType.AIRTAG, TrackerType.SMARTTAG, TrackerType.TILE, TrackerType.CHIPOLO, TrackerType.GOOGLE_FIND_MY, TrackerType.FIND_MY_TAG -> return DeviceKind.TRACKER
            TrackerType.AIRPODS -> return DeviceKind.AUDIO
            else -> {}
        }
        // What Vigil identified is the best evidence, then its title, then the name the device broadcasts.
        for (text in listOfNotNull(kind, title, name)) {
            val t = text.lowercase()
            RULES.firstOrNull { it.second.containsMatchIn(t) }?.let { return it.first }
        }
        // Find My's "away from its owner" signal is an iPhone, iPad, Mac or Watch; most often an iPhone.
        return if (type == TrackerType.APPLE_DEVICE) DeviceKind.PHONE else DeviceKind.OTHER
    }
}
