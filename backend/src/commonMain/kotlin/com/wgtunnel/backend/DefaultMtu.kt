package com.wgtunnel.backend

import kotlinx.coroutines.flow.Flow

/** MTU for a single-hop tunnel whose config doesn't set one. */
internal expect fun defaultTunnelMtu(): Int

/** The MTU of the network tunnels run over, null where tunnels aren't sized from it. */
internal expect fun underlayLinkMtu(): Int?

/** [underlayLinkMtu] as it changes. Empty where tunnels don't follow it. */
internal expect fun underlayLinkMtuUpdates(): Flow<Int>
