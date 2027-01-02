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
    suspend fun phones(ctx: Context, reachable: Boolean = true): Set<Node>? = runCatching {
        Wearable.getCapabilityClient(ctx)
            .getCapability(Proto.CAP_PHONE, if (reachable) CapabilityClient.FILTER_REACHABLE else CapabilityClient.FILTER_ALL)
            .await().nodes
    }.getOrNull()

    // Older watch caches did not record their owner. Require a unique pairing
    // rather than assuming the only currently reachable phone is the right one.
    private suspend fun resolve(ctx: Context, owner: String?, nodes: Set<Node>): String? {
        val selected = owner ?: PairedPhone.target(null,
            phones(ctx, reachable = false)?.map { it.id }?.toSet() ?: return null
        ) ?: return null
        return PairedPhone.target(selected, nodes.map { it.id }.toSet())
    }

    /** Sends to Vigil on the phone. False when no phone with Vigil can be reached right now. */
    suspend fun send(ctx: Context, path: String, data: ByteArray = ByteArray(0)): Boolean {
        val nodes = phones(ctx) ?: return false
        val target = resolve(ctx, WatchStore.owner(ctx), nodes) ?: return false
        return runCatching { Wearable.getMessageClient(ctx).sendMessage(target, path, data).await() }.isSuccess
    }

    // A failed send can still be delivered. Never retry SOS on a second node.
    suspend fun sendSos(ctx: Context, request: String, owner: String?): Boolean {
        WatchStore.beginSos(ctx, request)
        val nodes = phones(ctx) ?: return false
        val target = resolve(ctx, owner, nodes) ?: return false
        if (owner != null && WatchStore.owner(ctx) != owner) return false
        if (!WatchStore.expectSos(ctx, target, request)) return false
        return runCatching {
            Wearable.getMessageClient(ctx).sendMessage(target, Proto.PATH_SOS, request.toByteArray()).await()
        }.isSuccess
    }

    /** Reads the phone's last state straight from the Data Layer (used when the app opens). */
    suspend fun readState(ctx: Context) {
        val old = WatchStore.owner(ctx)
        val known = phones(ctx, reachable = false)?.map { it.id }?.toSet() ?: return
        // A transient reachability failure is not an unpairing.
        if (old != null && old !in known && known.isNotEmpty()) WatchStore.clearState(ctx, old)
        val owner = PairedPhone.target(WatchStore.owner(ctx), known) ?: return
        val uri = Uri.Builder().scheme(PutDataRequest.WEAR_URI_SCHEME).authority(owner).path(Proto.PATH_STATE).build()
        val buf = runCatching { Wearable.getDataClient(ctx).getDataItems(uri).await() }.getOrNull() ?: return
        try {
            val json = buf.firstOrNull { it.uri.host == owner }?.let { DataMapItem.fromDataItem(it).dataMap.getString("json") }
            if (json != null) WatchStore.saveState(ctx, owner, json)
        } finally { buf.release() }
    }
}
