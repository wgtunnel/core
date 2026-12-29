package com.wgtunnel.backend

import com.wgtunnel.backend.model.split.AppSplit
import com.wgtunnel.backend.split.DesktopAppSplit

internal actual fun applyAppSplit(rules: AppSplit?): Boolean = DesktopAppSplit.apply(rules)
