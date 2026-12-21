package com.wgtunnel.backend.state

/**
 * How far failure recovery has progressed with a tunnel, for auto-tunnel to decide when to fall
 * back. Stages only move forward within an episode. A wake, unlock or network change restarts the
 * pass at [Recovering].
 */
enum class RecoveryStage {
    /** No failure episode. */
    Idle,

    /** A failure episode is running. It ends as soon as the tunnel is Healthy. */
    Recovering,

    /** Failing continuously for the tunnel's recovery timer (its bounce delay). */
    TimerElapsed,

    /**
     * Every enabled recovery option was tried once (DDNS, the IP family fallbacks and one bounce)
     * and the tunnel is still failing 15 s after the bounce. With seamless recovery off, the
     * fallbacks were tried and the recovery timer ran out.
     */
    PassExhausted,
}
