package app.vigil.security.radar

import app.vigil.security.radar.BluetoothTracker.TrackerType

/** Kinds of trackers and what Vigil calls them. Apart from [BluetoothTracker], which needs a phone, so that rules using it can be tested. */
internal object TrackerWords {
    /** Tags made to be attached to things (and so to be hidden on a person). */
    val TAGS = setOf(TrackerType.AIRTAG, TrackerType.FIND_MY_TAG, TrackerType.SMARTTAG, TrackerType.TILE, TrackerType.CHIPOLO, TrackerType.GOOGLE_FIND_MY)

    fun label(type: TrackerType): String = when (type) {
        TrackerType.AIRTAG -> "Apple AirTag"
        TrackerType.SMARTTAG -> "Samsung SmartTag"
        TrackerType.TILE -> "Tile"
        TrackerType.CHIPOLO -> "Chipolo"
        TrackerType.GOOGLE_FIND_MY -> "Google Find My tag"
        TrackerType.FIND_MY_TAG -> "Find My tag (Chipolo, Pebblebee, Eufy…)"
        TrackerType.AIRPODS -> "AirPods away from their owner"
        TrackerType.APPLE_DEVICE -> "Apple device away from its owner (iPhone, iPad, Mac or Watch)"
        TrackerType.UNKNOWN -> "Bluetooth device"
    }
}
