package com.wgtunnel.backend.util

import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive

/** runCatching that lets the caller's cancellation through instead of turning it into a failure. */
internal suspend inline fun <R> runSuspendCatching(block: () -> R): Result<R> =
    try {
        Result.success(block())
    } catch (t: Throwable) {
        currentCoroutineContext().ensureActive()
        Result.failure(t)
    }
