package com.wgtunnel.backend

import com.wgtunnel.backend.model.split.AppSplit

/**
 * Hands the host-wide per-app rules to native enforcement, or clears them with null. Returns false
 * when they couldn't be applied. Android splits apps in its VpnService instead, so it's a no-op
 * there.
 */
internal expect fun applyAppSplit(rules: AppSplit?): Boolean
