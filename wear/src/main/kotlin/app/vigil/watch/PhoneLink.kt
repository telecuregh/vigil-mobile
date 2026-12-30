package app.vigil.watch

import android.content.Context
import android.net.Uri
import com.google.android.gms.wearable.CapabilityClient
import com.google.android.gms.wearable.DataMapItem
import com.google.android.gms.wearable.Node
import com.google.android.gms.wearable.PutDataRequest
import com.google.android.gms.wearable.Wearable
import kotlinx.coroutines.tasks.await

/** Talking to Vigil on the paired phone, directly through Google Play services (no server). */
object PhoneLink {
    /** Phones with Vigil: [reachable] ones only, or every one ever paired. */
    suspend fun phones(ctx: Context, reachable: Boolean = true): Set<Node> = runCatching {
        Wearable.getCapabilityClient(ctx)
            .getCapability(Proto.CAP_PHONE, if (reachable) CapabilityClient.FILTER_REACHABLE else CapabilityClient.FILTER_ALL)
            .await().nodes
    }.getOrDefault(emptySet())

    /** Sends to Vigil on the phone. False when no phone with Vigil can be reached right now. */
    suspend fun send(ctx: Context, path: String, data: ByteArray = ByteArray(0)): Boolean {
        val nodes = phones(ctx)
        // Prefer the phone in Bluetooth reach when there are several.
        val ordered = nodes.sortedByDescending { it.isNearby }
        val mc = Wearable.getMessageClient(ctx)
        for (n in ordered) if (runCatching { mc.sendMessage(n.id, path, data).await() }.isSuccess) return true
        return false
    }

    /** Reads the phone's last state straight from the Data Layer (used when the app opens). */
    suspend fun readState(ctx: Context) {
        val uri = Uri.Builder().scheme(PutDataRequest.WEAR_URI_SCHEME).path(Proto.PATH_STATE).build()
        val buf = runCatching { Wearable.getDataClient(ctx).getDataItems(uri).await() }.getOrNull() ?: return
        try {
            val json = buf.firstOrNull()?.let { DataMapItem.fromDataItem(it).dataMap.getString("json") }
            if (json != null) WatchStore.saveState(ctx, json)
        } finally { buf.release() }
    }
}
