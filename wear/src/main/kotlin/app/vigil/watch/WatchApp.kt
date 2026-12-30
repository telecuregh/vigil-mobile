package app.vigil.watch

import android.app.Application

class WatchApp : Application() {
    override fun onCreate() {
        super.onCreate()
        Alerts.createChannels(this)
        WatchStore.load(this)
        WatchStore.state(this)?.let { WatchStore.applyPlan(this, it.premium) }
    }
}
