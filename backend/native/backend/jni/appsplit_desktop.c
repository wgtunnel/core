//go:build !android
#include <jni.h>
#include <stdlib.h>

extern int setAppSplit(char *rules_json, int n);
extern char *getAppSplitSupport(void);

JNIEXPORT jint JNICALL
Java_com_wgtunnel_backend_split_DesktopAppSplitNative_setAppSplit(
        JNIEnv *env, jclass clazz, jbyteArray rulesJson)
{
    (void)clazz;
    /* UTF-8 bytes, not GetStringUTFChars: its modified UTF-8 garbles characters outside the BMP,
       like an emoji in an app's path */
    if (rulesJson == NULL) return -1;
    jbyte *b = (*env)->GetByteArrayElements(env, rulesJson, NULL);
    if (b == NULL) return -1;
    int rc = setAppSplit((char *)b, (int)(*env)->GetArrayLength(env, rulesJson));
    (*env)->ReleaseByteArrayElements(env, rulesJson, b, JNI_ABORT);
    return (jint)rc;
}

JNIEXPORT jstring JNICALL
Java_com_wgtunnel_backend_split_DesktopAppSplitNative_getAppSplitSupport(
        JNIEnv *env, jclass clazz)
{
    char *json;
    jstring ret;
    (void)clazz;

    json = getAppSplitSupport();
    if (json == NULL)
        return (*env)->NewStringUTF(env, "{\"supported\":false,\"reason\":\"unknown\"}");
    ret = (*env)->NewStringUTF(env, json);
    free(json);
    return ret;
}
