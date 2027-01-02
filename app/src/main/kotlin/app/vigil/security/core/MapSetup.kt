package app.vigil.security.core

import android.content.Context
import app.vigil.security.BuildConfig
import org.osmdroid.config.Configuration
import org.osmdroid.tileprovider.tilesource.OnlineTileSourceBase
import org.osmdroid.util.MapTileIndex
import java.io.File

/**
 * One setup for every map in Vigil. Map pictures ("tiles") are kept in the app's own storage, not the throwaway cache,
 * so an area someone saved for offline use is still there when they have no signal. Kept for a year, up to about 600 MB.
 */
object MapSetup {
    fun apply(ctx: Context) {
        Configuration.getInstance().apply {
            userAgentValue = "ShieldLark/${BuildConfig.VERSION_NAME} (app.vigil.security; +https://shieldlark.holysteps.org)"
            osmdroidBasePath = File(ctx.filesDir, "osmdroid")
            osmdroidTileCache = File(ctx.filesDir, "osmdroid/tiles")
            tileFileSystemCacheMaxBytes = 600L * 1024 * 1024
            tileFileSystemCacheTrimBytes = 500L * 1024 * 1024
            expirationOverrideDuration = 365L * 24 * 3_600_000
        }
    }

    /**
     * Aerial imagery from the US Geological Survey's National Map: public domain, no account or fee, about 1 m detail.
     * It covers the United States and its territories; elsewhere it only has a coarse world picture.
     * The service stores pictures down to zoom level 16; closer than that the map enlarges them.
     */
    val SATELLITE: OnlineTileSourceBase = object : OnlineTileSourceBase(
        "USGSImagery", 0, 16, 256, "",
        arrayOf("https://basemap.nationalmap.gov/arcgis/rest/services/USGSImageryOnly/MapServer/tile/"),
        "Imagery: USGS The National Map",
    ) {
        override fun getTileURLString(pMapTileIndex: Long): String =
            baseUrl + MapTileIndex.getZoom(pMapTileIndex) + "/" + MapTileIndex.getY(pMapTileIndex) + "/" + MapTileIndex.getX(pMapTileIndex)
    }

    /** The most tiles one "save this area" may fetch, to stay a polite user of a free public service. */
    const val MAX_SAVE_TILES = 2500
}
