package app.keyfold.android.core

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.launch

/** One unlocked session. NSD refreshes timestamps often, so compare only routing information. */
internal class LanAutoSync(
    localId: String,
    contacts: Map<String, String>,
    candidates: Flow<List<DiscoveredLanPeer>>,
    private val sync: suspend (String, Int, String) -> SyncRunSummary
) {
    private data class Address(val host: String, val port: Int, val tag: String)
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private val pending = mutableMapOf<String, Job>()
    private val addresses = mutableMapOf<String, Address>()

    init {
        scope.launch {
            candidates.collect { list ->
                val next = list.mapNotNull { peer ->
                    val id = contacts[peer.id] ?: return@mapNotNull null
                    id to Address(peer.host, peer.port, peer.id)
                }.toMap()
                synchronized(this@LanAutoSync) {
                    for (id in addresses.keys - next.keys) verified(id)
                    for ((id, address) in next) {
                        if (addresses[id] != address) {
                            schedule(id, address, if (localId < id) 150L else 1_200L)
                        }
                    }
                    addresses.clear()
                    addresses.putAll(next)
                }
            }
        }
    }

    @Synchronized fun changed(except: String? = null) {
        for ((id, address) in addresses) if (id != except) schedule(id, address, 400L)
    }

    @Synchronized fun verified(id: String) {
        pending.remove(id)?.cancel()
    }

    fun stop() = scope.cancel()

    private fun schedule(id: String, address: Address, wait: Long, attempt: Int = 0) {
        pending.remove(id)?.cancel()
        pending[id] = scope.launch {
            delay(wait)
            synchronized(this@LanAutoSync) {
                if (pending[id] !== coroutineContext[Job] || addresses[id] != address) return@launch
                pending.remove(id)
            }
            // Once the transfer has started, edits queue a follow-up instead of cancelling it.
            try {
                val result = sync(address.host, address.port, address.tag)
                if (result.checkpointVerified || result.peerLockedDelivered || result.missingParentHex != null) return@launch
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                // A service can still be advertised while its peer locks or changes address.
            }
            synchronized(this@LanAutoSync) {
                if (addresses[id] == address && id !in pending) {
                    val delays = longArrayOf(2_000, 5_000, 15_000, 60_000)
                    val index = minOf(attempt, delays.lastIndex)
                    schedule(id, address, delays[index], index + 1)
                }
            }
        }
    }
}
