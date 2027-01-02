package app.vigil.watch

import androidx.concurrent.futures.CallbackToFutureAdapter
import androidx.wear.protolayout.ActionBuilders
import androidx.wear.protolayout.ColorBuilders.argb
import androidx.wear.protolayout.DeviceParametersBuilders
import androidx.wear.protolayout.DimensionBuilders
import androidx.wear.protolayout.LayoutElementBuilders
import androidx.wear.protolayout.ModifiersBuilders
import androidx.wear.protolayout.ResourceBuilders
import androidx.wear.protolayout.TimelineBuilders
import androidx.wear.protolayout.material.CircularProgressIndicator
import androidx.wear.protolayout.material.ProgressIndicatorColors
import androidx.wear.protolayout.material.Text
import androidx.wear.protolayout.material.Typography
import androidx.wear.protolayout.material.layouts.EdgeContentLayout
import androidx.wear.tiles.RequestBuilders
import androidx.wear.tiles.TileBuilders
import androidx.wear.tiles.TileService
import com.google.common.util.concurrent.ListenableFuture

/** The Vigil tile: security score ring, and the latest serious alert. Tap to open Vigil on the watch. */
class VigilTileService : TileService() {

    override fun onTileRequest(requestParams: RequestBuilders.TileRequest): ListenableFuture<TileBuilders.Tile> =
        CallbackToFutureAdapter.getFuture { c ->
            c.set(tile(requestParams.deviceConfiguration))
            "vigil-tile"
        }

    override fun onTileResourcesRequest(requestParams: RequestBuilders.ResourcesRequest): ListenableFuture<ResourceBuilders.Resources> =
        CallbackToFutureAdapter.getFuture { c ->
            c.set(ResourceBuilders.Resources.Builder().setVersion(RES).build())
            "vigil-res"
        }

    private fun tile(device: DeviceParametersBuilders.DeviceParameters): TileBuilders.Tile {
        val cached = WatchStore.state(this)
        val s = cached?.takeIf { it.fresh(System.currentTimeMillis()) }
        val score = s?.score ?: 0
        val color = when {
            s == null -> 0xFF9E9E9E
            score >= 80 && s.missing.isBlank() -> 0xFF26A69A
            score >= 50 -> 0xFFFFB300
            else -> 0xFFEF5350
        }.toInt()
        val secondary = when {
            s == null && cached != null -> "Out of date. Tap to refresh"
            s == null -> "Open ShieldLark on your phone"
            !s.premium -> "Premium adds ShieldLark to your watch"
            s.missing.isNotBlank() -> s.label
            s.alertTitle.isBlank() -> "${s.label} · no serious alerts"
            else -> s.alertTitle
        }
        val layout = EdgeContentLayout.Builder(device)
            .setEdgeContent(
                CircularProgressIndicator.Builder()
                    .setProgress(if (s == null) 0f else score / 100f)
                    .setCircularProgressIndicatorColors(ProgressIndicatorColors(color, 0x33FFFFFF))
                    .build()
            )
            .setPrimaryLabelTextContent(Text.Builder(this, "ShieldLark").setTypography(Typography.TYPOGRAPHY_CAPTION1).setColor(argb(color)).build())
            .setContent(Text.Builder(this, if (s == null) "–" else "$score").setTypography(Typography.TYPOGRAPHY_DISPLAY1).setColor(argb(0xFFFFFFFF.toInt())).build())
            .setSecondaryLabelTextContent(Text.Builder(this, secondary).setTypography(Typography.TYPOGRAPHY_CAPTION2).setMaxLines(2).setColor(argb(0xFFBDBDBD.toInt())).build())
            .build()
        val open = ModifiersBuilders.Clickable.Builder()
            .setId("open")
            .setOnClick(
                ActionBuilders.LaunchAction.Builder()
                    .setAndroidActivity(ActionBuilders.AndroidActivity.Builder().setPackageName(packageName).setClassName(MainActivity::class.java.name).build())
                    .build()
            )
            .build()
        val root = LayoutElementBuilders.Box.Builder()
            .setWidth(DimensionBuilders.expand())
            .setHeight(DimensionBuilders.expand())
            .setModifiers(ModifiersBuilders.Modifiers.Builder().setClickable(open).build())
            .addContent(layout)
            .build()
        return TileBuilders.Tile.Builder()
            .setResourcesVersion(RES)
            .setFreshnessIntervalMillis(5 * 60_000L)
            .setTileTimeline(TimelineBuilders.Timeline.fromLayoutElement(root))
            .build()
    }

    companion object { private const val RES = "1" }
}
