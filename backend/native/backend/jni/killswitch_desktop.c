//go:build !android
#include <jni.h>
#include <stdlib.h>

#include "include/vpn_jni.h"

extern int setKillSwitch(int enabled);
extern int getKillSwitchStatus(void);
extern int setKillSwitchAllowedNetworks(struct go_string cidrs_csv);
extern int getKillSwitchAllowedNetworksEnabled(void);
extern int hasLeftoverKillSwitch(void);
extern int releaseKillSwitch(int across_reboot);
extern int setKillSwitchAcrossReboot(int enabled);
extern int setInstanceName(char* name);
extern int purgeKillSwitch(void);
extern int clearTunnelNetworkState(void);

JNIEXPORT jint JNICALL
Java_com_wgtunnel_backend_service_DesktopKillSwitchNative_setKillSwitch(
        JNIEnv *env, jclass clazz, jint enabled)
{
    (void)env;
    (void)clazz;
    return (jint)setKillSwitch((int)enabled);
}

JNIEXPORT jint JNICALL
Java_com_wgtunnel_backend_service_DesktopKillSwitchNative_getKillSwitchStatus(
        JNIEnv *env, jclass clazz)
{
    (void)env;
    (void)clazz;
    return (jint)getKillSwitchStatus();
}

JNIEXPORT jint JNICALL
Java_com_wgtunnel_backend_service_DesktopKillSwitchNative_setKillSwitchAllowedNetworks(
        JNIEnv *env, jclass clazz, jstring cidrsCsv)
{
    const char *utf = NULL;
    struct go_string g;
    int ret;
    (void)clazz;

    g = jstring_to_go(env, cidrsCsv, &utf);
    ret = setKillSwitchAllowedNetworks(g);
    release_jstring(env, cidrsCsv, utf);
    return (jint)ret;
}

JNIEXPORT jint JNICALL
Java_com_wgtunnel_backend_service_DesktopKillSwitchNative_getKillSwitchAllowedNetworksEnabled(
        JNIEnv *env, jclass clazz)
{
    (void)env;
    (void)clazz;
    return (jint)getKillSwitchAllowedNetworksEnabled();
}

JNIEXPORT jint JNICALL
Java_com_wgtunnel_backend_system_DesktopFirewallNative_hasLeftoverRules(
        JNIEnv *env, jclass clazz)
{
    (void)env;
    (void)clazz;
    return (jint)hasLeftoverKillSwitch();
}

JNIEXPORT jint JNICALL
Java_com_wgtunnel_backend_system_DesktopFirewallNative_release(
        JNIEnv *env, jclass clazz, jint across_reboot)
{
    (void)env;
    (void)clazz;
    return (jint)releaseKillSwitch((int)across_reboot);
}

JNIEXPORT jint JNICALL
Java_com_wgtunnel_backend_system_DesktopFirewallNative_setAcrossReboot(
        JNIEnv *env, jclass clazz, jint enabled)
{
    (void)env;
    (void)clazz;
    return (jint)setKillSwitchAcrossReboot((int)enabled);
}

JNIEXPORT jint JNICALL
Java_com_wgtunnel_backend_system_DesktopFirewallNative_purge(
        JNIEnv *env, jclass clazz)
{
    (void)env;
    (void)clazz;
    return (jint)purgeKillSwitch();
}

JNIEXPORT jint JNICALL
Java_com_wgtunnel_backend_system_DesktopFirewallNative_clearTunnelNetworkState(
        JNIEnv *env, jclass clazz)
{
    (void)env;
    (void)clazz;
    return (jint)clearTunnelNetworkState();
}

JNIEXPORT jint JNICALL
Java_com_wgtunnel_backend_system_DesktopFirewallNative_setInstanceName(
        JNIEnv *env, jclass clazz, jstring name)
{
    (void)clazz;
    if (name == NULL) return -1;
    const char *utf = (*env)->GetStringUTFChars(env, name, NULL);
    if (utf == NULL) return -1;
    int rc = setInstanceName((char *)utf);
    (*env)->ReleaseStringUTFChars(env, name, utf);
    return (jint)rc;
}
