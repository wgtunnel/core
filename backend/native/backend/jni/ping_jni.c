#include <jni.h>
#include <stdlib.h>

#include "include/vpn_jni.h"

extern char *PingSync(struct go_string host, int count);

JNIEXPORT jstring JNICALL
Java_com_wgtunnel_backend_ping_Pinger_pingSync(
        JNIEnv *env, jclass c, jstring host, jint count)
{
    const char *h = NULL;
    struct go_string gh;
    char *cresult = NULL;
    jstring jresult = NULL;

    (void)c;

    gh = jstring_to_go(env, host, &h);
    cresult = PingSync(gh, (int)count);
    release_jstring(env, host, h);

    if (cresult == NULL) {
        return NULL;
    }
    jresult = (*env)->NewStringUTF(env, cresult);
    free(cresult);          /* Go allocated with C.CString */
    return jresult;
}
