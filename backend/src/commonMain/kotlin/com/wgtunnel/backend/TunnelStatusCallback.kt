package com.wgtunnel.backend

interface TunnelStatusCallback {
    fun onStatus(handle: Int, code: Int)

    // The tunnel's DNS status changed, json is a TunnelDnsStatus
    fun onDnsStatus(handle: Int, json: String) {}
}
