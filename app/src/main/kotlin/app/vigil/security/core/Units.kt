package app.vigil.security.core

/** Speed and distance in the unit the user picked (miles by default for US; kilometers if they switch). */
object Units {
    val metric: Boolean get() = Prefs.unitsMetric
    fun speed(kmh: Double): String = if (metric) "%.0f km/h".format(kmh) else "%.0f mph".format(kmh * 0.621371)
    fun speedMs(ms: Double): String = speed(ms * 3.6)
    fun distance(km: Double): String = if (metric) "%.1f km".format(km) else "%.1f mi".format(km * 0.621371)
    /** Short distances: feet / meters. */
    fun short(m: Double): String = if (metric) "%.0f m".format(m) else "%.0f ft".format(m * 3.28084)
    fun speedUnit() = if (metric) "km/h" else "mph"
    fun distanceUnit() = if (metric) "km" else "mi"
}
