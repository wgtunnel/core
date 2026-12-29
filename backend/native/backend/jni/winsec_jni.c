//go:build !android
#include <jni.h>
#include <stdlib.h>
#include <string.h>

#include "include/vpn_jni.h"

extern char *FileOwnerSid(char *path, int n);
extern char *ProtectSecret(struct go_string b64);
extern char *UnprotectSecret(struct go_string b64);
extern int RunAsAdminWait(struct go_string path, struct go_string args);
extern char *CurrentUserSid(void);
extern char *FileDacl(char *path, int n);
extern char *SetFileDacl(char *path, int pathLen, char *sddl, int sddlLen, int replace);
extern long long WindowsBootId(void);
extern char *WindowsProfiles(void);

static jstring transform(JNIEnv *env, jstring in, char *(*fn)(struct go_string))
{
    const char *utf = NULL;
    struct go_string g;
    char *res;
    jstring out;

    g = jstring_to_go(env, in, &utf);
    res = fn(g);
    release_jstring(env, in, utf);
    if (res == NULL) {
        return NULL;
    }
    out = (*env)->NewStringUTF(env, res);
    free(res);
    return out;
}

/* The WindowsSecurityNative calls pass UTF-8 as byte arrays: JNI's modified UTF-8 would
 * garble characters outside the BMP. Takes ownership of res. */
static jbyteArray take_bytes(JNIEnv *env, char *res)
{
    jbyteArray out;
    jsize n;
    if (res == NULL) {
        return NULL;
    }
    n = (jsize)strlen(res);
    out = (*env)->NewByteArray(env, n);
    if (out != NULL) {
        (*env)->SetByteArrayRegion(env, out, 0, n, (const jbyte *)res);
    }
    free(res);
    return out;
}

/* An array that couldn't be read fails the call with an exception, not a NULL result: for
 * setFileDacl NULL means success. */
static jbyteArray unpinned(JNIEnv *env)
{
    jclass c;
    if (!(*env)->ExceptionCheck(env)) {
        c = (*env)->FindClass(env, "java/lang/OutOfMemoryError");
        if (c != NULL) {
            (*env)->ThrowNew(env, c, "array not readable");
        }
    }
    return NULL;
}

JNIEXPORT jstring JNICALL
Java_com_wgtunnel_backend_system_SystemSecretNative_protect(
        JNIEnv *env, jclass clazz, jstring b64)
{
    (void)clazz;
    return transform(env, b64, ProtectSecret);
}

JNIEXPORT jstring JNICALL
Java_com_wgtunnel_backend_system_SystemSecretNative_unprotect(
        JNIEnv *env, jclass clazz, jstring b64)
{
    (void)clazz;
    return transform(env, b64, UnprotectSecret);
}

JNIEXPORT jbyteArray JNICALL
Java_com_wgtunnel_backend_system_FileOwnerNative_ownerSid(
        JNIEnv *env, jclass clazz, jbyteArray path)
{
    jbyte *p;
    char *sid;
    (void)clazz;

    p = (*env)->GetByteArrayElements(env, path, NULL);
    if (p == NULL) {
        return unpinned(env);
    }
    sid = FileOwnerSid((char *)p, (int)(*env)->GetArrayLength(env, path));
    (*env)->ReleaseByteArrayElements(env, path, p, JNI_ABORT);
    return take_bytes(env, sid);
}

JNIEXPORT jint JNICALL
Java_com_wgtunnel_backend_system_ElevationNative_runAsAdmin(
        JNIEnv *env, jclass clazz, jstring path, jstring args)
{
    const char *path_utf = NULL;
    const char *args_utf = NULL;
    struct go_string gp, ga;
    int ret;
    (void)clazz;

    gp = jstring_to_go(env, path, &path_utf);
    ga = jstring_to_go(env, args, &args_utf);
    ret = RunAsAdminWait(gp, ga);
    release_jstring(env, path, path_utf);
    release_jstring(env, args, args_utf);
    return (jint)ret;
}

JNIEXPORT jbyteArray JNICALL
Java_com_wgtunnel_backend_system_WindowsSecurityNative_currentUserSid(
        JNIEnv *env, jclass clazz)
{
    (void)clazz;
    return take_bytes(env, CurrentUserSid());
}

JNIEXPORT jbyteArray JNICALL
Java_com_wgtunnel_backend_system_WindowsSecurityNative_fileDacl(
        JNIEnv *env, jclass clazz, jbyteArray path)
{
    jbyte *p;
    char *res;
    (void)clazz;

    p = (*env)->GetByteArrayElements(env, path, NULL);
    if (p == NULL) {
        return unpinned(env);
    }
    res = FileDacl((char *)p, (int)(*env)->GetArrayLength(env, path));
    (*env)->ReleaseByteArrayElements(env, path, p, JNI_ABORT);
    return take_bytes(env, res);
}

JNIEXPORT jbyteArray JNICALL
Java_com_wgtunnel_backend_system_WindowsSecurityNative_setFileDacl(
        JNIEnv *env, jclass clazz, jbyteArray path, jbyteArray sddl, jboolean replace)
{
    jbyte *p;
    jbyte *s;
    char *err;
    (void)clazz;

    p = (*env)->GetByteArrayElements(env, path, NULL);
    if (p == NULL) {
        return unpinned(env);
    }
    s = (*env)->GetByteArrayElements(env, sddl, NULL);
    if (s == NULL) {
        (*env)->ReleaseByteArrayElements(env, path, p, JNI_ABORT);
        return unpinned(env);
    }
    err = SetFileDacl((char *)p, (int)(*env)->GetArrayLength(env, path),
                      (char *)s, (int)(*env)->GetArrayLength(env, sddl),
                      replace == JNI_TRUE ? 1 : 0);
    (*env)->ReleaseByteArrayElements(env, sddl, s, JNI_ABORT);
    (*env)->ReleaseByteArrayElements(env, path, p, JNI_ABORT);
    return take_bytes(env, err);
}

JNIEXPORT jlong JNICALL
Java_com_wgtunnel_backend_system_WindowsSecurityNative_bootId(JNIEnv *env, jclass clazz)
{
    (void)env;
    (void)clazz;
    return (jlong)WindowsBootId();
}

JNIEXPORT jbyteArray JNICALL
Java_com_wgtunnel_backend_system_WindowsSecurityNative_profiles(JNIEnv *env, jclass clazz)
{
    (void)clazz;
    return take_bytes(env, WindowsProfiles());
}
