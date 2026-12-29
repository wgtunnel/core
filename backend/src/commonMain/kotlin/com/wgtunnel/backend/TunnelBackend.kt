package com.wgtunnel.backend

import co.touchlab.kermit.Logger
import com.wgtunnel.backend.dns.CustomDnsResolver
import com.wgtunnel.backend.dns.EndpointResolver
import com.wgtunnel.backend.dns.SystemDnsResolver
import com.wgtunnel.backend.dns.UnderlayNetworkSynchronizer
import com.wgtunnel.backend.enums.Ipv6Support
import com.wgtunnel.backend.event.TunnelEvent
import com.wgtunnel.backend.exception.BackendException
import com.wgtunnel.backend.exception.ShellException
import com.wgtunnel.backend.features.ActiveConfigMonitor
import com.wgtunnel.backend.features.TunnelRecovery
import com.wgtunnel.backend.model.BackendMode
import com.wgtunnel.backend.model.EnginePath
import com.wgtunnel.backend.model.EngineStartResult
import com.wgtunnel.backend.model.KillSwitchConfig
import com.wgtunnel.backend.model.dns.BootstrapResolution
import com.wgtunnel.backend.model.dns.DnsBoostrapMode
import com.wgtunnel.backend.model.dns.ResolvedHost
import com.wgtunnel.backend.model.dns.TunnelDnsConfig
import com.wgtunnel.backend.service.RuntimeManager
import com.wgtunnel.backend.shell.ShellExecutor
import com.wgtunnel.backend.state.ActiveTunnel
import com.wgtunnel.backend.state.BackendStatus
import com.wgtunnel.backend.state.BootstrapState
import com.wgtunnel.backend.state.KillSwitchState
import com.wgtunnel.backend.system.NetworkMonitor
import com.wgtunnel.backend.system.PowerManager
import com.wgtunnel.backend.system.ipv6Support
import com.wgtunnel.backend.util.PublicKey
import com.wgtunnel.backend.util.UrlParse
import com.wgtunnel.backend.util.freshBounceFamily
import com.wgtunnel.backend.util.hasDynamicEndpoints
import com.wgtunnel.backend.util.hasIpv6Peers
import com.wgtunnel.backend.util.initialBootstrapFamily
import com.wgtunnel.backend.util.peerIpv6Support
import com.wgtunnel.backend.util.rebuildModeWithHostMap
import com.wgtunnel.backend.util.runSuspendCatching
import com.wgtunnel.backend.util.withEndpointsFrom
import com.wgtunnel.backend.util.withResolvedEndpoints
import com.wgtunnel.parser.ActiveConfig
import com.wgtunnel.parser.Config
import com.wgtunnel.parser.MultihopApps
import com.wgtunnel.parser.MultihopMtu
import com.wgtunnel.parser.PeerSection
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicLong
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.filterNotNull
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.mapNotNull
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.job
import kotlinx.coroutines.launch
import kotlinx.coroutines.supervisorScope
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull

// A fresh peer resolve, room for the custom DNS upstream lookup (5s) plus the query and a retry
private val FRESH_RESOLVE_TIMEOUT = 15.seconds

class TunnelBackend(
    private val scope: CoroutineScope,
    override val applicationProvider: ApplicationProvider,
    private val networkMonitor: NetworkMonitor,
) : Backend, TunnelStatusCallback {

    private val log = Logger.withTag("TunnelBackend")
    private val runtimeManager = RuntimeManager(applicationProvider)
    private val engine: TunnelEngine = WireGuardTunnelEngine(runtimeManager)
    private val shellExecutor by lazy { ShellExecutor() }
    private val powerManager: PowerManager = PowerManager(applicationProvider)
    private val systemDnsResolver = SystemDnsResolver(networkMonitor)
    private val appSplit = AppSplitController()

    private val _status = MutableStateFlow(BackendStatus())
    override val status: StateFlow<BackendStatus> = _status.asStateFlow()

    private val _events = MutableSharedFlow<TunnelEvent>(extraBufferCapacity = 32)
    override val events = _events.asSharedFlow()

    private val tunnelMutex = Mutex()

    private val tunnelJobs = ConcurrentHashMap<Int, Job>()
    private val byHandle = ConcurrentHashMap<Int, Int>()
    private val byTunnelId = ConcurrentHashMap<Int, Int>()
    private val pendingResolutionJobs = ConcurrentHashMap<Int, Job>()
    private val enginePaths = ConcurrentHashMap<Int, EnginePath>()

    // The order tunnels were started in, kept across their engine restarts (recovery, path
    // moves), which reset uptime: the newest tunnel's app rules are enforced, see syncAppSplit
    private val startOrder = ConcurrentHashMap<Int, Long>()
    private val startCount = AtomicLong()

    private data class StartRequest(
        val tunnel: Tunnel,
        val mode: BackendMode,
        val tunnelDnsConfig: TunnelDnsConfig?,
        val outerConfig: Config?,
    )

    // What each tunnel was started with, to restart one the kill switch moves while it bootstraps
    private val startRequests = ConcurrentHashMap<Int, StartRequest>()

    /**
     * Handles for which native start succeeded. stopVpn/turnProxyTunnelOff releases those; any
     * other reserved handle must be released via [releaseTunnelHandle].
     */
    private val nativeOwnedHandles = ConcurrentHashMap.newKeySet<Int>()

    init {
        BackendLog.applyDefaultIfNeeded()
        if (!loadBackendNativeLibrary()) {
            log.e { "Failed to load native backend library; tunnel will not function" }
        }
        BackendRuntime.install(runtimeManager, this, applicationProvider)
        setStatusCallback(this)
        UnderlayNetworkSynchronizer(networkMonitor, scope)
        scope.launch { underlayLinkMtuUpdates().collect { followNetworkMtu(it) } }
    }

    // Desktop VPN tunnels without an MTU follow the network's, like the official desktop clients,
    // changing the interface in place. Proxy mode's netstack can't change MTU while running.
    private suspend fun followNetworkMtu(linkMtu: Int) = tunnelMutex.withLock {
        _status.value.activeTunnels.forEach { [id, active] ->
            if (!active.followsNetworkMtu) return@forEach
            val mode = active.mode as? BackendMode.Vpn ?: return@forEach
            val mtu = MultihopMtu.singleHopAutoMtu(mode.config, linkMtu)
            val current = mode.config.`interface`.mtu
            if (current == mtu) return@forEach
            val handle = byTunnelId[id] ?: return@forEach
            if (!runtimeManager.getOrCreateVpnRuntime().setMtu(handle, mtu)) {
                log.w { "Tunnel $id: couldn't change MTU $current to $mtu for the network" }
                return@forEach
            }
            log.i { "Tunnel $id: MTU $current changed to $mtu to follow the network" }
            val config = mode.config.copy(`interface` = mode.config.`interface`.copy(mtu = mtu))
            updateActiveTunnel(id) { it.copy(mode = mode.withConfig(config)) }
        }
    }

    private val endpointResolver =
        EndpointResolver(
            networkMonitor = networkMonitor,
            systemDns = systemDnsResolver,
            getDnsMode = { _status.value.dnsMode },
            isKillSwitchEnabled = { _status.value.killSwitch.enabled },
            createCustomResolver = { config, bypass ->
                CustomDnsResolver(config, bypass, systemDnsResolver)
            },
        )

    override fun onStatus(handle: Int, code: Int) {
        val state = Tunnel.State.fromNative(code)
        if (state == null) {
            log.w { "onStatus: unknown code=$code handle=$handle, acking" }
            ackStatus(handle, code)
            return
        }

        val tunnelId = byHandle[handle]
        if (tunnelId != null) {
            applyTransportState(tunnelId, state)
            log.d { "onStatus: applied handle=$handle code=$code tunnelId=$tunnelId state=$state" }
            ackStatus(handle, code)
            return
        }

        log.w { "onStatus: unmapped handle=$handle code=$code state=$state, acking" }
        ackStatus(handle, code)
    }

    private fun applyTransportState(tunnelId: Int, state: Tunnel.State) {
        val current = _status.value.activeTunnels[tunnelId]?.transportState
        if (current != state) {
            log.i { "transportState tunnelId=$tunnelId $current → $state" }
            updateTunnelTransportState(tunnelId, state)
        }
    }

    override suspend fun start(
        tunnel: Tunnel,
        mode: BackendMode,
        tunnelDnsConfig: TunnelDnsConfig?,
        outerConfig: Config?,
    ): Result<Unit> = tunnelMutex.withLock {
        startLocked(StartRequest(tunnel, mode, tunnelDnsConfig, outerConfig))
    }

    private fun enginePathFor(mode: BackendMode) =
        EnginePath.of(
            mode,
            killSwitch = _status.value.killSwitch.enabled,
            killSwitchHoldsInterface = runtimeManager.killSwitchHoldsInterface,
        )

    private suspend fun startLocked(request: StartRequest): Result<Unit> {
        val (tunnel, mode, tunnelDnsConfig, outerConfig) = request
        return try {
            if (_status.value.activeTunnels.containsKey(tunnel.id)) {
                log.w { "Tunnel ${tunnel.id} already running" }
                return Result.success(Unit)
            }
            startRequests[tunnel.id] = request
            val path = enginePathFor(mode)
            enginePaths[tunnel.id] = path

            // AllowedIPs is narrowed by DisallowedIPs here, so the engine, routes and recovery see
            // the ranges that really go through the tunnel.
            // MTUs are sized here: multihop fits the exit inside the entry and, on desktop, the
            // entry inside the network. A single hop without an MTU gets the platform default,
            // and an IPv6 tunnel never runs below 1280.
            val (exit, entry, adjustments) =
                MultihopMtu.balance(
                    mode.config.resolved(),
                    outerConfig?.resolved(),
                    singleHopDefault = defaultTunnelMtu(),
                    linkMtu = underlayLinkMtu(),
                )
            adjustments.forEach { log.i { "Tunnel ${tunnel.id}: $it" } }
            val appConfig = multihopAppConfig(tunnel, mode, exit, entry)
            val followsNetworkMtu =
                path == EnginePath.Vpn &&
                    entry == null &&
                    mode.config.`interface`.mtu?.takeIf { it > 0 } == null
            val mode = mode.withConfig(appConfig)

            addOrReplaceActiveTunnel(
                tunnel.id,
                ActiveTunnel(
                    tunnel = tunnel,
                    transportState = Tunnel.State.Starting,
                    mode = mode,
                    tunnelDnsConfig = tunnelDnsConfig,
                    outerConfig = entry,
                    followsNetworkMtu = followsNetworkMtu,
                ),
            )
            applicationProvider.refreshStatusUi()

            val scriptsEnabled = tunnel.scriptsEnabled

            if (scriptsEnabled) mode.config.`interface`.preUp?.let { runScripts(it, tunnel.id) }

            setupServicesForPath(tunnel, mode, path, tunnelDnsConfig, entry)

            if (needsBootstrap(mode, tunnelDnsConfig, entry)) {
                pendingResolutionJobs[tunnel.id] =
                    startTunnelBootstrapJob(tunnel, mode, tunnelDnsConfig, entry)
            } else {
                startEngineAndRegister(tunnel.id, mode, tunnelDnsConfig, outerConfig = entry)
                if (scriptsEnabled) {
                    mode.config.`interface`.postUp?.let { runScripts(it, tunnel.id) }
                }
                tunnelJobs[tunnel.id] = startTunnelJobs(tunnel, mode)
            }
            Result.success(Unit)
        } catch (t: Throwable) {
            // Cleans up a cancelled start too, so it can't leave a half started tunnel
            withContext(NonCancellable) { cleanup(tunnel.id) }
            currentCoroutineContext().ensureActive()
            Result.failure(t)
        }
    }

    /**
     * In Android VPN mode, the exit's app lists merged with the entry's. Desktop ignores app lists.
     */
    private fun multihopAppConfig(
        tunnel: Tunnel,
        mode: BackendMode,
        exit: Config,
        entry: Config?,
    ): Config {
        if (entry == null || mode !is BackendMode.Vpn || !runtimeManager.vpnUsesOsTunFd) return exit
        return when (val result = MultihopApps.merge(exit, entry)) {
            is MultihopApps.Result.Merged -> {
                if (result.exit != exit) {
                    log.i { "Tunnel ${tunnel.id}: applying the multihop entry's excluded apps" }
                }
                result.exit
            }
            is MultihopApps.Result.NoAppsLeft ->
                throw BackendException.MultihopNoAppsLeft(
                    "The multihop entry tunnel excludes every app this tunnel includes, so no " +
                        "app could use the VPN",
                    result.included,
                )
        }
    }

    private suspend fun startEngineAndRegister(
        tunnelId: Int,
        mode: BackendMode,
        tunnelDnsConfig: TunnelDnsConfig?,
        destroyRuntimeOnFailure: Boolean = true,
        outerConfig: Config? = null,
    ): EngineStartResult =
        withContext(NonCancellable) {
            val handle = allocateTunnelHandle()
            if (handle < 0) {
                throw BackendException.InternalError("Failed to allocate tunnel handle")
            }

            // Map before native start so onStatus can apply immediately.
            byTunnelId[tunnelId]?.let { oldHandle ->
                if (oldHandle != handle) {
                    byHandle.remove(oldHandle)
                    abandonHandle(oldHandle)
                }
            }
            byHandle[handle] = tunnelId
            byTunnelId[tunnelId] = handle

            try {
                // We snapshot kill switch state onto the DNS config here as the single
                // choke point before native start. Android has no live native kill
                // switch signal has it does a full teardown on change desktop reads
                // live firewall state instead and ignores this field.
                val killSwitchStampedDnsConfig =
                    tunnelDnsConfig?.copy(killSwitchEnabled = _status.value.killSwitch.enabled)
                val strictSplitTunnel =
                    _status.value.activeTunnels[tunnelId]?.tunnel?.strictSplitTunnel == true
                val result =
                    engine.start(
                        tunnelId,
                        handle,
                        mode,
                        enginePaths[tunnelId] ?: enginePathFor(mode),
                        killSwitchStampedDnsConfig,
                        destroyRuntimeOnFailure,
                        outerConfig,
                        strictSplitTunnel,
                    )
                nativeOwnedHandles.add(handle)
                updateActiveTunnel(tunnelId) {
                    it.copy(
                        interfaceName = result.interfaceName,
                        uptime = System.currentTimeMillis(),
                    )
                }
                startOrder.computeIfAbsent(tunnelId) { startCount.incrementAndGet() }
                syncAppSplit()
                result
            } catch (t: Throwable) {
                byHandle.remove(handle)
                byTunnelId.remove(tunnelId, handle)
                abandonHandle(handle)
                throw t
            }
        }

    // Release a handle that never transferred ownership to a running native tunnel.
    private fun abandonHandle(handle: Int) {
        if (nativeOwnedHandles.remove(handle)) {
            return
        }
        releaseTunnelHandle(handle)
    }

    // DNS bootstrap waits for a network, but its IPv6 reading can still be settling. A short wait
    // avoids picking a family on a reading the monitor does not have yet.
    private suspend fun awaitIpv6Support(): Ipv6Support =
        withTimeoutOrNull(2.seconds) {
                networkMonitor.networkState.first { it.ipv6Support() != Ipv6Support.Unknown }
            }
            .ipv6Support()

    private suspend fun bootstrapAndStart(
        tunnel: Tunnel,
        mode: BackendMode,
        tunnelDnsConfig: TunnelDnsConfig? = null,
        outerConfig: Config? = null,
    ) {
        updateTunnelBootstrapState(tunnel.id, BootstrapState.ResolvingDns)
        log.i {
            "VPN: TUN is up (black-hole), resolving peer endpoints for ${tunnel.name} " +
                "before TurnOn"
        }

        val bootstrapResolution =
            endpointResolver.resolve(mode, tunnelDnsConfig, listOfNotNull(outerConfig))

        // select peer endpoint IP family based on network state and preference. A multihop exit
        // reaches its peers through the entry tunnel, so its family follows that tunnel instead.
        val networkIpv6 = awaitIpv6Support()
        val peerIpv6 = peerIpv6Support(outerConfig, networkIpv6)
        val familyOverride = initialBootstrapFamily(tunnel.ipStrategy, peerIpv6)
        log.i {
            "Endpoint family: strategy=${tunnel.ipStrategy::class.simpleName} " +
                "networkIpv6=$networkIpv6 peerIpv6=$peerIpv6 → $familyOverride"
        }

        // No current endpoints yet, builds host map based on family preference
        val hostMap =
            bootstrapResolution.toHostMap(
                currentEndpoints = emptyMap(),
                familyOverride = familyOverride,
                networkIpv6 = peerIpv6,
            )
        val runtimeMode = mode.rebuildModeWithHostMap(hostMap)
        val runtimeOuter = outerConfig?.let { outer ->
            val entryFamily = initialBootstrapFamily(tunnel.entryIpStrategy, networkIpv6)
            val entryHosts =
                bootstrapResolution.toHostMap(
                    currentEndpoints = emptyMap(),
                    familyOverride = entryFamily,
                    networkIpv6 = networkIpv6,
                )
            log.i {
                val families =
                    outer.peers
                        .mapNotNull { entryHosts[it.publicKey]?.host }
                        .map {
                            if (it.startsWith("[")) "v6" else "v4"
                        }
                "Entry endpoint family: strategy=${tunnel.entryIpStrategy::class.simpleName} " +
                    "networkIpv6=$networkIpv6 → $entryFamily endpoints=$families"
            }
            outer.withResolvedEndpoints(entryHosts)
        }
        mode.config.peers.forEach { (val publicKey, val endpoint) ->
            val chosen = runtimeMode.config.peers.firstOrNull { it.publicKey == publicKey }
            val resolved = hostMap[publicKey]
            log.d {
                val key =
                    if (publicKey.length <= 10) publicKey
                    else "${publicKey.take(4)}…${publicKey.takeLast(4)}"
                "Using endpoint $key $endpoint → ${chosen?.endpoint}" +
                    (resolved?.forcedPort?.let { " (ip4p port=$it)" } ?: "")
            }
        }

        updateActiveTunnel(tunnel.id) {
            it.copy(
                lastBootstrapResolution = bootstrapResolution,
                bootstrapState = BootstrapState.Complete,
            )
        }

        log.i { "VPN: bootstrap complete, bringing tunnel up (TurnOn) for ${tunnel.name}" }
        // pass our bootstrapped tunnel dns config
        startEngineAndRegister(
            tunnel.id,
            runtimeMode,
            bootstrapResolution.resolvedTunnelDnsConfig,
            outerConfig = runtimeOuter,
        )
    }

    // Desktop TurnOn consumes a pending iface created before bootstrap. Stop
    // closes that TUN, so bounce must create it again. Android keeps the
    // VpnService fd across bounce.
    private suspend fun recreateVpnInterfaceIfNeeded(tunnel: Tunnel, mode: BackendMode) {
        if (mode !is BackendMode.Vpn || runtimeManager.vpnUsesOsTunFd) return
        runtimeManager.getOrCreateVpnRuntime().createTunInterface(tunnel, mode.config, false)
    }

    // Should only be called if mode config is static
    private suspend fun restartWithCurrentMode(
        handle: Int,
        tunnel: Tunnel,
        mode: BackendMode,
        dns: TunnelDnsConfig?,
    ): Boolean {
        restartDevice(
            handle,
            tunnel,
            mode,
            mode,
            dns,
            outerConfig = activeOuterConfig(tunnel.id),
            dnsUnchanged = true,
        )
        return true
    }

    // A failed start here must not take the VPN down, see bounceTunnelDevice. dnsUnchanged
    // means dns is the config the tunnel is already running with, so an in-place refresh, which
    // cannot apply a new one, loses nothing.
    private suspend fun restartDevice(
        handle: Int,
        tunnel: Tunnel,
        stopMode: BackendMode,
        runtimeMode: BackendMode,
        dns: TunnelDnsConfig?,
        outerConfig: Config? = null,
        dnsUnchanged: Boolean = false,
    ) {
        val oldPath = enginePaths[tunnel.id]
        val newPath = enginePathFor(runtimeMode)
        val pathChanged = oldPath != null && oldPath != newPath
        if (
            !pathChanged && dnsUnchanged && refreshInPlace(handle, tunnel, runtimeMode, outerConfig)
        ) {
            return
        }
        stopNativeKeepMapped(handle, stopMode)
        if (pathChanged) {
            log.i { "Tunnel ${tunnel.id}: kill switch changed, moving $oldPath to $newPath" }
            releasePathServices(tunnel.id, oldPath)
            enginePaths[tunnel.id] = newPath
            setupServicesForPath(tunnel, runtimeMode, newPath, dns, outerConfig)
        }
        recreateVpnInterfaceIfNeeded(tunnel, runtimeMode)
        startEngineAndRegister(
            tunnel.id,
            runtimeMode,
            dns,
            destroyRuntimeOnFailure = false,
            outerConfig = outerConfig,
        )
    }

    // Windows only
    // Bounce without recreating the tun adapter, where the platform supports it. A
    // Wintun adapter created right after a wake fails and can stay broken until reboot, and the
    // bounce only needs new endpoints, fresh sockets and new handshakes. A hop's outer device is
    // rebuilt with the inner one, so hops take the full restart.
    private suspend fun refreshInPlace(
        handle: Int,
        tunnel: Tunnel,
        mode: BackendMode,
        outerConfig: Config?,
    ): Boolean {
        if (mode !is BackendMode.Vpn || runtimeManager.vpnUsesOsTunFd) return false
        if (outerConfig != null || activeOuterConfig(tunnel.id) != null) return false
        val refreshed = runtimeManager.getOrCreateVpnRuntime().refreshInPlace(handle, mode.config)
        if (refreshed) log.i { "Bounced tunnel ${tunnel.id} in place, keeping its adapter" }
        return refreshed
    }

    private fun activeOuterConfig(tunnelId: Int): Config? =
        _status.value.activeTunnels[tunnelId]?.outerConfig

    private suspend fun liveOuterEndpoints(handle: Int): Map<PublicKey, String?> =
        engine.getOuterActiveConfig(handle)?.peers?.associate { (val publicKey, val endpoint) ->
            publicKey to endpoint
        } ?: emptyMap()

    private fun resolvedOuterConfig(
        tunnelId: Int,
        hostMap: Map<PublicKey, ResolvedHost>?,
    ): Config? {
        val outer = activeOuterConfig(tunnelId) ?: return null
        if (hostMap.isNullOrEmpty()) return outer
        return outer.withResolvedEndpoints(hostMap)
    }

    /** Stop native tunnel and drop ownership; keep Kotlin maps until re-register. */
    private suspend fun stopNativeKeepMapped(handle: Int, mode: BackendMode) {
        nativeOwnedHandles.remove(handle)
        withContext(NonCancellable) { runSuspendCatching { engine.stop(handle, mode) } }
            .onFailure { log.w(it) { "stopNativeKeepMapped: engine.stop failed handle=$handle" } }
    }

    private suspend fun bounceActiveConfig(
        handle: Int,
        tunnel: Tunnel,
        mode: BackendMode,
        tunnelDnsConfig: TunnelDnsConfig?,
    ): Boolean {

        val activeConfig =
            engine.getActiveConfig(handle, mode)
                ?: run {
                    log.w {
                        "Unable to get active config for ${tunnel.name} for bounce, stopping bounce"
                    }
                    return false
                }

        val runtimeMode = mode.withEndpointsFrom(activeConfig)
        val previous = _status.value.activeTunnels[tunnel.id]?.lastBootstrapResolution
        // The entry keeps the family its recovery left it on
        val hostMap =
            previous?.toHostMap(
                currentEndpoints = liveOuterEndpoints(handle),
                networkIpv6 = networkMonitor.networkState.value.ipv6Support(),
            )
        restartDevice(
            handle,
            tunnel,
            mode,
            runtimeMode,
            tunnelDnsConfig,
            outerConfig = resolvedOuterConfig(tunnel.id, hostMap),
            dnsUnchanged = true,
        )
        return true
    }

    private suspend fun bounceWithFreshDns(
        handle: Int,
        tunnel: Tunnel,
        mode: BackendMode,
        tunnelDnsConfig: TunnelDnsConfig?,
    ): Boolean {
        val bootstrapResult =
            try {
                withTimeout(FRESH_RESOLVE_TIMEOUT) {
                    // reuse the cached resolve tunnelDnsConfig
                    endpointResolver.resolve(
                        mode,
                        tunnelDnsConfig,
                        listOfNotNull(activeOuterConfig(tunnel.id)),
                    )
                }
            } catch (_: TimeoutCancellationException) {
                log.w { "Bounce DNS timed out for tunnel ${tunnel.name}, bounce failed" }
                return false
            }

        val currentActiveConfig =
            engine.getActiveConfig(handle, mode)
                ?: run {
                    log.w {
                        "Failed to get the current active config for ${tunnel.name}, stopping the fresh DDNS bounce"
                    }
                    return false
                }

        val currentEndpoints =
            currentActiveConfig.peers.associate { (val publicKey, val endpoint) ->
                publicKey to endpoint
            }
        val networkIpv6 = networkMonitor.networkState.value.ipv6Support()
        val outer = activeOuterConfig(tunnel.id)
        val peerIpv6 = peerIpv6Support(outer, networkIpv6)
        val previousResolution = _status.value.activeTunnels[tunnel.id]?.lastBootstrapResolution
        val mergedResolution = bootstrapResult.mergeWith(previousResolution, peerIpv6)

        val familyOverride =
            freshBounceFamily(tunnel.ipStrategy, peerIpv6, currentActiveConfig.hasIpv6Peers())

        val hostMap =
            mergedResolution.toHostMap(
                currentEndpoints = currentEndpoints,
                familyOverride = familyOverride,
                networkIpv6 = peerIpv6,
            )
        val runtimeMode = mode.rebuildModeWithHostMap(hostMap)
        val outerHostMap = outer?.let {
            val liveOuter = liveOuterEndpoints(handle)
            mergedResolution.toHostMap(
                currentEndpoints = liveOuter,
                familyOverride =
                    freshBounceFamily(
                        tunnel.entryIpStrategy,
                        networkIpv6,
                        liveOuter.values.any { endpoint -> endpoint?.contains('[') == true },
                    ),
                networkIpv6 = networkIpv6,
            )
        }

        updateActiveTunnel(tunnel.id) {
            it.copy(
                bootstrapState = BootstrapState.Complete,
                lastBootstrapResolution = mergedResolution,
            )
        }

        restartDevice(
            handle,
            tunnel,
            mode,
            runtimeMode,
            mergedResolution.resolvedTunnelDnsConfig,
            outerConfig = resolvedOuterConfig(tunnel.id, outerHostMap),
            dnsUnchanged = mergedResolution.resolvedTunnelDnsConfig == tunnelDnsConfig,
        )
        return true
    }

    override suspend fun updateTunnel(tunnel: Tunnel): Result<Unit> = tunnelMutex.withLock {
        runSuspendCatching {
            val previous =
                _status.value.activeTunnels[tunnel.id]?.tunnel ?: return@runSuspendCatching
            updateActiveTunnel(tunnel.id) { it.copy(tunnel = tunnel) }
            // Only this tunnel's own new rules failing undoes them. Another tunnel's failure, or
            // an earlier one of this tunnel's retried here, is marked on that tunnel, which gets
            // its rules sent again; the rest of the update stands either way.
            if (
                !syncAppSplit() &&
                    tunnel.appSplit != previous.appSplit &&
                    _status.value.activeTunnels[tunnel.id]?.appSplitFailed == true
            ) {
                // The old rules are still enforced: say so, so the caller sees them differ and
                // tries again, rather than taking rules that never applied as in force. The whole
                // tunnel goes back, as a Tunnel can't be copied: callers change only its rules.
                updateActiveTunnel(tunnel.id) { it.copy(tunnel = previous) }
                syncAppSplit()
                error("Failed to apply app split rules")
            }
        }
    }

    override suspend fun bounceTunnelDevice(tunnelId: Int, withFreshResolution: Boolean): Boolean =
        tunnelMutex.withLock {
            bounceLocked(tunnelId, withFreshResolution)
        }

    private suspend fun bounceLocked(tunnelId: Int, withFreshResolution: Boolean): Boolean {
        val active = _status.value.activeTunnels[tunnelId] ?: return false
        val mode = active.mode ?: return false
        val tunnel = active.tunnel ?: return false
        val handle = byTunnelId[tunnel.id] ?: return false

        val runtimeTunnelDnsConfig = active.getRuntimeTunnelDnsConfig()

        return try {
            when {
                !mode.config.hasDynamicEndpoints() &&
                    active.outerConfig?.hasDynamicEndpoints() != true -> {
                    restartWithCurrentMode(handle, tunnel, mode, runtimeTunnelDnsConfig)
                }
                !withFreshResolution -> {
                    bounceActiveConfig(handle, tunnel, mode, runtimeTunnelDnsConfig)
                }
                else -> {
                    bounceWithFreshDns(handle, tunnel, mode, runtimeTunnelDnsConfig)
                }
            }
        } catch (t: CancellationException) {
            throw t
        } catch (t: Throwable) {
            log.e(t) { "Tunnel bounce failed for $tunnelId" }
            if (!isDeviceUp(tunnelId)) {
                // The old device is stopped and no new one started. Leave the VPN as it is and
                // the tunnel Down for the user to turn off, and stop recovery so it can't
                // keep restarting a tunnel that failed for a reason it can't fix.
                updateTunnelTransportState(tunnelId, Tunnel.State.Down)
                tunnelJobs.remove(tunnelId)?.cancel()
            }
            false
        }
    }

    private fun isDeviceUp(tunnelId: Int): Boolean =
        byTunnelId[tunnelId]?.let { it in nativeOwnedHandles } == true

    private fun startTunnelBootstrapJob(
        tunnel: Tunnel,
        mode: BackendMode,
        tunnelDnsConfig: TunnelDnsConfig? = null,
        outerConfig: Config? = null,
    ): Job {
        val job = scope.launch {
            try {
                bootstrapAndStart(tunnel, mode, tunnelDnsConfig, outerConfig)
                val scriptsEnabled = tunnel.scriptsEnabled
                if (scriptsEnabled) {
                    mode.config.`interface`.postUp?.let { runScripts(it, tunnel.id) }
                }

                tunnelJobs[tunnel.id] = startTunnelJobs(tunnel, mode)
            } catch (t: CancellationException) {
                log.d { "Bootstrap job cancelled for tunnel ${tunnel.id}" }
                // startEngineAndRegister is NonCancellable, a cancel after native start must
                // still tear the device down
                withContext(NonCancellable) {
                    tearDownIfRegistered(tunnel.id, mode)
                    cleanup(tunnel.id)
                }
                throw t
            } catch (t: Throwable) {
                log.e(t) { "Tunnel bootstrap failed for ${tunnel.id}" }
                withContext(NonCancellable) {
                    tearDownIfRegistered(tunnel.id, mode)
                    cleanup(tunnel.id)
                }
                _events.emit(TunnelEvent.StartFailed(tunnel.id, t))
            } finally {
                pendingResolutionJobs.remove(tunnel.id, coroutineContext.job)
            }
        }
        return job
    }

    /**
     * Stop native device if this tunnel already has a mapped handle, and drop handle maps. Safe to
     * call when cleanup has already run.
     */
    private suspend fun tearDownIfRegistered(tunnelId: Int, mode: BackendMode) {
        val handle = byTunnelId[tunnelId] ?: return
        stopAndReleaseHandle(handle, mode, tunnelId)
    }

    /**
     * Stop native if it owns tunnel handle, otherwise release the reservation. Always clears maps.
     */
    private suspend fun stopAndReleaseHandle(handle: Int, mode: BackendMode?, tunnelId: Int) {
        byHandle.remove(handle)
        byTunnelId.remove(tunnelId, handle)
        val nativeOwned = nativeOwnedHandles.remove(handle)
        when {
            nativeOwned && mode != null -> {
                withContext(NonCancellable) { runSuspendCatching { engine.stop(handle, mode) } }
                    .onFailure {
                        log.w(it) {
                            "stopAndReleaseHandle: engine.stop failed for tunnel $tunnelId"
                        }
                        // Native may not have released, free the reservation defensively.
                        releaseTunnelHandle(handle)
                    }
            }
            nativeOwned && mode == null -> {
                log.w {
                    "stopAndReleaseHandle: native-owned handle=$handle tunnel=$tunnelId with no mode"
                }
                releaseTunnelHandle(handle)
            }
            else -> releaseTunnelHandle(handle)
        }
    }

    private suspend fun setupServicesForPath(
        tunnel: Tunnel,
        mode: BackendMode,
        path: EnginePath,
        tunnelDnsConfig: TunnelDnsConfig?,
        outerConfig: Config?,
    ) {
        when (path) {
            EnginePath.BridgedVpn,
            EnginePath.ProtectedProxy -> {
                // The kill switch interface must exist for hev, and as the VPN runtime it protects
                // the tunnel's sockets
                runtimeManager.getOrCreateVpnRuntime()
                _status.value.killSwitch.config?.let { runtimeManager.setKillSwitch(it) }
            }
            EnginePath.Proxy -> runtimeManager.getOrCreateTunnelRuntime()
            EnginePath.Vpn -> {
                log.i {
                    "VPN: creating TUN/routes/firewall (black-hole) before bootstrap " +
                        "for ${tunnel.name} (id=${tunnel.id})"
                }
                val vpn = runtimeManager.getOrCreateVpnRuntime()
                // A multihop entry's AllowedIPs are routed too: what only the entry covers goes
                // straight through it.
                val entryRoutes =
                    outerConfig?.peers.orEmpty().flatMap { peer ->
                        peer.allowedIPs?.split(",").orEmpty().map { it.trim() }
                    }
                vpn.createTunInterface(tunnel, mode.config, tunnelDnsConfig != null, entryRoutes)
            }
        }
    }

    /** Releases what [path] alone held for this tunnel. The kill switch's interface stays. */
    private suspend fun releasePathServices(tunnelId: Int, path: EnginePath) {
        when (path) {
            EnginePath.Vpn -> {
                applyStrictSplit(enabled = false, included = emptyList(), excluded = emptyList())
                runtimeManager.destroyVpnRuntime(listOf(tunnelId))
            }
            EnginePath.Proxy -> {
                val others = enginePaths.count { [id, p] ->
                    id != tunnelId && p == EnginePath.Proxy
                }
                if (others == 0) runtimeManager.destroyTunnelRuntime()
            }
            EnginePath.BridgedVpn,
            EnginePath.ProtectedProxy -> Unit
        }
    }

    private suspend fun cleanup(tunnelId: Int) {
        // Cancel only as cleanup may run from that job. Do not join: recovery bounce is
        // NonCancellable and waits on tunnelMutex, which we hold here.
        pendingResolutionJobs.remove(tunnelId)?.cancel()
        tunnelJobs.remove(tunnelId)?.cancel()

        val mode = _status.value.activeTunnels[tunnelId]?.mode

        val handle = byTunnelId[tunnelId]
        if (handle != null) {
            stopAndReleaseHandle(handle, mode, tunnelId)
        }

        removeActiveTunnel(tunnelId)
        startOrder.remove(tunnelId)
        startRequests.remove(tunnelId)

        // The kill switch is independent and is not started or stopped here
        enginePaths[tunnelId]?.let { releasePathServices(tunnelId, it) }
        enginePaths.remove(tunnelId)
        syncAppSplit()
    }

    private suspend fun runScripts(commands: List<String>, tunnelId: Int) {
        try {
            commands.forEach { cmd ->
                withTimeout(3_000L.milliseconds) {
                    withContext(Dispatchers.IO) { shellExecutor.run(cmd) }
                }
            }
        } catch (t: Throwable) {
            if (t is CancellationException) {
                currentCoroutineContext().ensureActive()
            }
            log.w(t) { "Shell commands failed" }
            if (t is ShellException.NoAccess) {
                _events.emit(TunnelEvent.NoRootShellAccess(tunnelId = tunnelId))
            }
        }
    }

    override suspend fun stop(id: Int): Result<Unit> = tunnelMutex.withLock {
        runSuspendCatching {
            val activeTun = _status.value.activeTunnels[id] ?: return@runSuspendCatching
            updateTunnelTransportState(id, Tunnel.State.Stopping)
            try {
                stopTunnelInternal(id, activeTun)
            } finally {
                applicationProvider.refreshStatusUi()
            }
        }
    }

    private suspend fun stopTunnelInternal(tunnelId: Int, activeTunnel: ActiveTunnel) {
        updateTunnelTransportState(tunnelId, Tunnel.State.Stopping)

        // Bootstrap runs outside the start() mutex. Cancel and join so
        // start never maps a handle or startEngineAndRegister finishes and byTunnelId is set so we
        // can stop engine and prevent orphaned tunnels.
        val bootstrapJob = pendingResolutionJobs.remove(tunnelId)
        if (bootstrapJob != null) {
            bootstrapJob.cancel()
            bootstrapJob.join()
        }

        val handle = byTunnelId[tunnelId]
        val mode = activeTunnel.mode ?: _status.value.activeTunnels[tunnelId]?.mode
        val scriptsEnabled = activeTunnel.tunnel?.scriptsEnabled == true

        try {
            if (handle != null && mode != null && scriptsEnabled) {
                mode.config.`interface`.preDown?.let { runScripts(it, tunnelId) }
            }
            // cleanup() stops native / releases the handle reservation once.
            if (handle == null) {
                log.d {
                    "stopTunnel: no native handle for tunnel $tunnelId (start had not registered)"
                }
            }
        } finally {
            cleanup(tunnelId)
            if (handle != null && mode != null && scriptsEnabled) {
                mode.config.`interface`.postDown?.let { runScripts(it, tunnelId) }
            }
        }
    }

    override suspend fun setAllowedLocalNetworks(networks: Set<String>) = runSuspendCatching {
        runtimeManager.setAllowedLocalNetworks(networks)
    }

    override suspend fun setKillSwitch(config: KillSwitchConfig) = tunnelMutex.withLock {
        runSuspendCatching {
            runtimeManager.setKillSwitch(config)
            _status.update {
                it.copy(killSwitch = KillSwitchState(config))
            }
            moveEnginePaths()
            syncAppSplit()
            Unit
        }
    }

    override suspend fun disableKillSwitch() = tunnelMutex.withLock {
        runSuspendCatching {
            _status.update { it.copy(killSwitch = KillSwitchState()) }
            // VPN tunnels first, so their interface takes over from the kill switch's
            moveEnginePaths { it == EnginePath.Vpn }
            runtimeManager.setKillSwitch(null)
            // Proxy tunnels once the kill switch's interface is gone, or their first handshake
            // goes into it
            moveEnginePaths()
            syncAppSplit()
            Unit
        }
    }

    // Only VPN-path tunnels carry app rules: a proxy tunnel only sees what its clients send it
    private fun syncAppSplit(): Boolean {
        val vpnTunnels =
            _status.value.activeTunnels.mapNotNull { [id, active] ->
                if (enginePaths[id] != EnginePath.Vpn || active.uptime == null) {
                    return@mapNotNull null
                }
                val order = startOrder[id] ?: return@mapNotNull null
                Triple(id, order, active.tunnel?.appSplit)
            }
        val ok =
            appSplit.sync(
                vpnTunnels.map { it.second to it.third },
                killSwitchEnabled = _status.value.killSwitch.enabled,
            )
        // Mark the tunnel whose rules the host should enforce, so a failure shows in its status
        // and the caller can push the rules again, rather than taking them as in force
        val target = vpnTunnels.maxByOrNull { it.second }?.first
        _status.value.activeTunnels.forEach { [id, active] ->
            val failed = id == target && !ok
            if (active.appSplitFailed != failed) {
                updateActiveTunnel(id) { it.copy(appSplitFailed = failed) }
            }
        }
        return ok
    }

    // Android runs a tunnel differently behind the kill switch, so a change restarts its device
    private suspend fun moveEnginePaths(include: (EnginePath) -> Boolean = { true }) {
        _status.value.activeTunnels.forEach { [id, active] ->
            val mode = active.mode ?: return@forEach
            val old = enginePaths[id] ?: return@forEach
            val new = enginePathFor(mode)
            if (old == new || !include(new)) return@forEach
            runSuspendCatching {
                val handle = byTunnelId[id]
                if (handle != null && handle in nativeOwnedHandles) {
                    bounceLocked(id, withFreshResolution = false)
                } else {
                    // Still bootstrapping, so start it again on the new path
                    val request = startRequests[id] ?: return@forEach
                    stopTunnelInternal(id, active)
                    startLocked(request.copy(tunnel = active.tunnel ?: request.tunnel)).getOrThrow()
                }
            }
                .onFailure { log.e(it) { "Tunnel $id: failed to move from $old to $new" } }
        }
        applicationProvider.refreshStatusUi()
    }

    override suspend fun setBootstrapDnsMode(mode: DnsBoostrapMode) {
        _status.update { it.copy(dnsMode = mode) }
        log.i { "DNS Bootstrap mode set to: ${mode::class.simpleName}" }
        log.d { "DNS Bootstrap mode detail: ${UrlParse.redactCredentials(mode.toString())}" }
    }

    override suspend fun setPacketTtl(ttl: Int?) {
        val value = ttl?.takeIf { it in 1..255 } ?: 0
        VpnBackend.setPacketTtl(value)
        log.i { "Packet TTL set to ${if (value == 0) "system default" else value}" }
    }

    override suspend fun stopAllActiveTunnels() = tunnelMutex.withLock {
        val vpnIds = enginePaths.filterValues { it == EnginePath.Vpn }.keys.toList()
        _status.value.activeTunnels.forEach { [id, tunnel] -> stopTunnelInternal(id, tunnel) }
        applicationProvider.refreshStatusUi()
        runtimeManager.destroyTunnelRuntime()
        runtimeManager.destroyVpnRuntime(vpnIds)
        Result.success(Unit)
    }

    private fun updateStatus(transform: (BackendStatus) -> BackendStatus) {
        _status.update(transform)
    }

    fun addOrReplaceActiveTunnel(id: Int, tunnel: ActiveTunnel) {
        updateStatus { current ->
            current.copy(activeTunnels = current.activeTunnels + (id to tunnel))
        }
    }

    fun updateActiveTunnel(id: Int, transform: (ActiveTunnel) -> ActiveTunnel) {
        updateStatus { current ->
            val existing = current.activeTunnels[id] ?: return@updateStatus current
            current.copy(activeTunnels = current.activeTunnels + (id to transform(existing)))
        }
    }

    fun removeActiveTunnel(id: Int) {
        updateStatus { current -> current.copy(activeTunnels = current.activeTunnels - id) }
    }

    fun updateTunnelTransportState(id: Int, newState: Tunnel.State) {
        updateActiveTunnel(id) { tunnel ->
            val stateChanged = tunnel.transportState != newState
            tunnel.copy(
                transportState = newState,
                lastHealthChangeMs =
                    if (stateChanged || tunnel.lastHealthChangeMs == 0L) {
                        System.currentTimeMillis()
                    } else {
                        tunnel.lastHealthChangeMs
                    },
            )
        }
    }

    private fun needsBootstrap(
        mode: BackendMode,
        cfg: TunnelDnsConfig?,
        outerConfig: Config? = null,
    ): Boolean =
        mode.config.hasDynamicEndpoints() ||
            (outerConfig?.hasDynamicEndpoints() == true) ||
            (cfg?.needsResolve() == true)

    fun updateTunnelBootstrapState(id: Int, newState: BootstrapState) {
        updateActiveTunnel(id) { tunnel -> tunnel.copy(bootstrapState = newState) }
    }

    private fun liveRecoveryFeature(
        active: ActiveTunnel,
        mode: BackendMode,
    ): Tunnel.Feature.Recovery {
        val hasDynamicEndpoints =
            mode.config.hasDynamicEndpoints() || (active.outerConfig?.hasDynamicEndpoints() == true)
        val feature =
            active.tunnel?.features?.filterIsInstance<Tunnel.Feature.Recovery>()?.firstOrNull()
                ?: TunnelRecovery.IDLE_RECOVERY
        val ipv6Restore =
            (active.tunnel?.ipStrategy as? Tunnel.IpStrategy.PreferIpv6)?.recoveryEnabled ?: false
        return feature.copy(
            dynamicDnsRecovery = feature.dynamicDnsRecovery && hasDynamicEndpoints,
            ipv6Recovery = hasDynamicEndpoints && ipv6Restore,
            // Neither is tied to the IPv6 setting, a dead path in either family must not strand
            // the tunnel. IPv6 fallback can move an IPv4 tunnel's peers to IPv6, and only the IPv4
            // fallback moves them back.
            ipv4Fallback = hasDynamicEndpoints,
            ipv6Fallback = hasDynamicEndpoints,
        )
    }

    /**
     * Recovery features for a multihop entry. Bouncing stays with the exit's recovery, which
     * restarts both hops.
     */
    private fun entryRecoveryFeature(active: ActiveTunnel): Tunnel.Feature.Recovery {
        val hasDynamicEndpoints = active.outerConfig?.hasDynamicEndpoints() == true
        val tunnel = active.tunnel
        val ipv6Restore =
            (tunnel?.entryIpStrategy as? Tunnel.IpStrategy.PreferIpv6)?.recoveryEnabled ?: false
        return Tunnel.Feature.Recovery(
            seamlessRecovery = false,
            dynamicDnsRecovery = hasDynamicEndpoints && tunnel?.entryDynamicDnsRecovery == true,
            ipv4Fallback = hasDynamicEndpoints,
            ipv6Recovery = hasDynamicEndpoints && ipv6Restore,
            ipv6Fallback = hasDynamicEndpoints,
        )
    }

    private fun recoverySnapshots(
        tunnelId: Int,
        networkIpv6: (ActiveTunnel, Ipv6Support) -> Ipv6Support,
        recovery: (ActiveTunnel) -> Tunnel.Feature.Recovery,
    ): Flow<TunnelRecovery.Snapshot> =
        combine(
                status.mapNotNull { it.activeTunnels[tunnelId] },
                networkMonitor.networkState.filterNotNull(),
                powerManager.powerState,
            ) { active, network, (val awake, val wakeCount) ->
                TunnelRecovery.Snapshot(
                    shouldArmFailureRecovery = active.shouldArmFailureRecovery(network.isUsable),
                    shouldKeepFailureRecoveryEpisode =
                        active.shouldKeepFailureRecoveryEpisode(network.isUsable),
                    transportHealthy = active.isTransportHealthy(),
                    bootstrapPending =
                        active.bootstrapState is BootstrapState.ResolvingDns ||
                            active.bootstrapState is BootstrapState.UpdatingPeers,
                    lastResolvedPeers = active.lastBootstrapResolution?.peerKeyResults,
                    networkIpv6 = networkIpv6(active, network.ipv6Support()),
                    activeNetworkKey = network.key,
                    networkValidated = network.isValidated,
                    deviceAwake = awake,
                    wakeEpoch = wakeCount,
                    recovery = recovery(active),
                )
            }
            .distinctUntilChanged()

    private suspend fun resolveFreshFor(
        tunnelId: Int,
        mode: BackendMode,
    ): BootstrapResolution? {
        val active = _status.value.activeTunnels[tunnelId] ?: return null
        return try {
            withTimeout(FRESH_RESOLVE_TIMEOUT) {
                endpointResolver.resolve(mode, active.getRuntimeTunnelDnsConfig())
            }
        } catch (_: TimeoutCancellationException) {
            log.w { "Recovery Resolve: fresh peer resolve timed out for tunnel $tunnelId" }
            null
        }
    }

    private fun exitRecoveryHost(tunnel: Tunnel, mode: BackendMode) =
        object : TunnelRecovery.Host {
            // The exit's peers are reached through the entry tunnel when there is one
            override fun observe() =
                recoverySnapshots(
                    tunnel.id,
                    networkIpv6 = { active, network ->
                        peerIpv6Support(active.outerConfig, network)
                    },
                    recovery = { liveRecoveryFeature(it, mode) },
                )

            override suspend fun getActiveConfig(): ActiveConfig? {
                val handle = byTunnelId[tunnel.id] ?: return null
                return engine.getActiveConfig(handle, mode)
            }

            override suspend fun resolveFresh() = resolveFreshFor(tunnel.id, mode)

            override suspend fun updatePeers(peers: List<PeerSection>) {
                val handle = byTunnelId[tunnel.id] ?: return
                engine.updatePeers(handle, mode, peers)
            }

            override suspend fun bounce(withFreshResolution: Boolean): Boolean =
                bounceTunnelDevice(tunnel.id, withFreshResolution)

            override fun updateActiveTunnel(transform: (ActiveTunnel) -> ActiveTunnel) =
                this@TunnelBackend.updateActiveTunnel(tunnel.id, transform)

            override suspend fun emit(event: TunnelEvent) = _events.emit(event)
        }

    private fun entryRecoveryHost(tunnel: Tunnel, mode: BackendMode, outer: Config) =
        object : TunnelRecovery.Host {
            override fun observe() =
                recoverySnapshots(
                    tunnel.id,
                    networkIpv6 = { _, network -> network },
                    recovery = ::entryRecoveryFeature,
                )

            override suspend fun getActiveConfig(): ActiveConfig? {
                val handle = byTunnelId[tunnel.id] ?: return null
                return engine.getOuterActiveConfig(handle)
            }

            override suspend fun resolveFresh() = resolveFreshFor(tunnel.id, mode.withConfig(outer))

            override suspend fun updatePeers(peers: List<PeerSection>) {
                val handle = byTunnelId[tunnel.id] ?: return
                engine.updateOuterPeers(handle, outer, peers)
            }

            // Never called, the entry's recovery has seamless recovery off
            override suspend fun bounce(withFreshResolution: Boolean): Boolean = false

            override fun updateActiveTunnel(transform: (ActiveTunnel) -> ActiveTunnel) =
                this@TunnelBackend.updateActiveTunnel(tunnel.id, transform)

            override suspend fun emit(event: TunnelEvent) = _events.emit(event)
        }

    private fun startTunnelJobs(tunnel: Tunnel, mode: BackendMode): Job {
        return scope.launch {
            log.i { "Tunnel jobs started for tunnel ${tunnel.id} (${tunnel.name})" }
            supervisorScope {
                val monitor =
                    ActiveConfigMonitor(
                        tunnelId = tunnel.id,
                        host =
                            object : ActiveConfigMonitor.Host {
                                override suspend fun getActiveConfig(): ActiveConfig? {
                                    val handle = byTunnelId[tunnel.id] ?: return null
                                    return engine.getActiveConfig(handle, mode)
                                }

                                override suspend fun getOuterActiveConfig(): ActiveConfig? {
                                    if (activeOuterConfig(tunnel.id) == null) return null
                                    val handle = byTunnelId[tunnel.id] ?: return null
                                    return engine.getOuterActiveConfig(handle)
                                }

                                override fun updateActiveConfig(
                                    config: ActiveConfig?,
                                    outer: ActiveConfig?,
                                ) {
                                    updateActiveTunnel(tunnel.id) {
                                        it.copy(
                                            activeConfig = config,
                                            outerActiveConfig = outer,
                                            lastStatsAtMs = System.currentTimeMillis(),
                                        )
                                    }
                                }

                                override fun isEnabled(): Boolean =
                                    _status.value.activeTunnels[tunnel.id]?.tunnel?.features?.any {
                                        it is Tunnel.Feature.ActiveConfigMonitor
                                    } == true

                                override fun interval(): Duration {
                                    val seconds =
                                        _status.value.activeTunnels[tunnel.id]
                                            ?.tunnel
                                            ?.features
                                            ?.filterIsInstance<Tunnel.Feature.ActiveConfigMonitor>()
                                            ?.firstOrNull()
                                            ?.intervalSeconds ?: 3
                                    return seconds.seconds
                                }

                                override fun isInteractive(): Boolean = powerManager.isInteractive()

                                override suspend fun awaitInteractive() {
                                    powerManager.powerState.first { powerManager.isInteractive() }
                                }
                            },
                    )
                monitor.start(this)

                TunnelRecovery(
                        tunnelId = tunnel.id,
                        config = mode.config,
                        stabilizeWindow =
                            TunnelRecovery.TUNNEL_HEALTH_STABILIZE_WINDOW_MILLIS.milliseconds,
                        host = exitRecoveryHost(tunnel, mode),
                    )
                    .start(this)
                // A multihop entry gets its own recovery, with its own settings, for its own peers
                activeOuterConfig(tunnel.id)?.let { outer ->
                    TunnelRecovery(
                            tunnelId = tunnel.id,
                            config = outer,
                            stabilizeWindow =
                                TunnelRecovery.TUNNEL_HEALTH_STABILIZE_WINDOW_MILLIS.milliseconds,
                            host = entryRecoveryHost(tunnel, mode, outer),
                            logTag = "TunnelRecovery/entry",
                            // The exit's recovery reports for the chain, as both share its health
                            reportsStage = false,
                        )
                        .start(this)
                }
                awaitCancellation()
            }
        }
    }

    external fun setStatusCallback(tunnelStatusCallback: TunnelStatusCallback?)

    // Tells native that Kotlin applied status for the tunnel handle
    external fun ackStatus(handle: Int, code: Int)

    // Reserve a free native tunnel handle before start so status can be mapped first.
    external fun allocateTunnelHandle(): Int

    // Free a reserved handle that never became a running native tunnel.
    external fun releaseTunnelHandle(handle: Int)
}
