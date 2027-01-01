#include <jni.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "keyfold_ffi.h"

static void throw_crypto_error(JNIEnv *env, int32_t code) {
    jclass cls = (*env)->FindClass(env, "app/keyfold/android/core/KeyfoldCryptoException");
    if (cls == NULL) {
        jclass fallback = (*env)->FindClass(env, "java/lang/RuntimeException");
        (*env)->ThrowNew(env, fallback, "Keyfold native error");
        return;
    }
    jmethodID ctor = (*env)->GetMethodID(env, cls, "<init>", "(I)V");
    if (ctor == NULL) {
        (*env)->ThrowNew(env, cls, "Keyfold native error");
        return;
    }
    jobject ex = (*env)->NewObject(env, cls, ctor, (jint)code);
    if (ex != NULL) {
        (*env)->Throw(env, (jthrowable)ex);
    }
}

static jbyteArray buffer_to_jbytearray_and_free(JNIEnv *env, KeyfoldBuffer buf) {
    jbyteArray out = (*env)->NewByteArray(env, (jsize)buf.len);
    if (out != NULL && buf.ptr != NULL && buf.len > 0) {
        (*env)->SetByteArrayRegion(env, out, 0, (jsize)buf.len, (const jbyte *)buf.ptr);
    }
    keyfold_buffer_free(buf);
    return out;
}

/* Text from the core is standard UTF-8. `NewStringUTF` expects Java's modified UTF-8 and mangles
 * characters outside the BMP (emoji in a title or note), so `String` decodes the bytes itself. */
static jstring buffer_to_jstring_and_free(JNIEnv *env, KeyfoldBuffer buf) {
    jsize len = (jsize)buf.len;
    jbyteArray bytes = (*env)->NewByteArray(env, len);
    if (bytes != NULL && buf.ptr != NULL && len > 0) {
        (*env)->SetByteArrayRegion(env, bytes, 0, len, (const jbyte *)buf.ptr);
    }
    keyfold_buffer_free(buf);
    if (bytes == NULL) {
        return NULL; /* OutOfMemoryError is already pending. */
    }
    jstring str = NULL;
    jclass string_cls = (*env)->FindClass(env, "java/lang/String");
    jmethodID ctor = string_cls != NULL
        ? (*env)->GetMethodID(env, string_cls, "<init>", "([BLjava/lang/String;)V")
        : NULL;
    jstring charset = ctor != NULL ? (*env)->NewStringUTF(env, "UTF-8") : NULL;
    if (charset != NULL) {
        str = (jstring)(*env)->NewObject(env, string_cls, ctor, bytes, charset);
    }
    /* The byte copy may hold secrets: wipe it, keeping any pending exception for the caller. */
    jthrowable pending = (*env)->ExceptionOccurred(env);
    if (pending != NULL) {
        (*env)->ExceptionClear(env);
    }
    jbyte *raw = len > 0 ? (*env)->GetByteArrayElements(env, bytes, NULL) : NULL;
    if (raw != NULL) {
        memset(raw, 0, (size_t)len);
        (*env)->ReleaseByteArrayElements(env, bytes, raw, 0);
    }
    if (pending != NULL) {
        (*env)->Throw(env, pending);
        return NULL;
    }
    return str;
}

static jbyteArray bytes_to_jbytearray(JNIEnv *env, const uint8_t *data, size_t len) {
    jbyteArray arr = (*env)->NewByteArray(env, (jsize)len);
    if (arr != NULL && len > 0) {
        (*env)->SetByteArrayRegion(env, arr, 0, (jsize)len, (const jbyte *)data);
    }
    return arr;
}

/* ---- Key Generation & Emergency Kit ---- */

JNIEXPORT jbyteArray JNICALL
Java_app_keyfold_android_core_KeyfoldNative_generateSecretKey(JNIEnv *env, jclass clazz) {
    (void)clazz;
    uint8_t out[32];
    int32_t rc = keyfold_generate_secret_key(out);
    if (rc != KF_OK) { throw_crypto_error(env, rc); return NULL; }
    jbyteArray res = bytes_to_jbytearray(env, out, 32);
    memset(out, 0, sizeof(out));
    return res;
}

JNIEXPORT jstring JNICALL
Java_app_keyfold_android_core_KeyfoldNative_formatSecretKey(JNIEnv *env, jclass clazz, jbyteArray keyArr) {
    (void)clazz;
    if (keyArr == NULL || (*env)->GetArrayLength(env, keyArr) != 32) {
        throw_crypto_error(env, KF_ERR_INVALID_SECRET_KEY);
        return NULL;
    }
    jbyte *key = (*env)->GetByteArrayElements(env, keyArr, NULL);
    KeyfoldBuffer buf = {NULL, 0, 0};
    int32_t rc = keyfold_format_secret_key((const uint8_t *)key, &buf);
    (*env)->ReleaseByteArrayElements(env, keyArr, key, JNI_ABORT);
    if (rc != KF_OK) { throw_crypto_error(env, rc); return NULL; }
    return buffer_to_jstring_and_free(env, buf);
}

JNIEXPORT jbyteArray JNICALL
Java_app_keyfold_android_core_KeyfoldNative_parseSecretKey(JNIEnv *env, jclass clazz, jbyteArray utf8Arr) {
    (void)clazz;
    if (utf8Arr == NULL) { throw_crypto_error(env, KF_ERR_NULL_POINTER); return NULL; }
    jsize len = (*env)->GetArrayLength(env, utf8Arr);
    jbyte *ptr = (*env)->GetByteArrayElements(env, utf8Arr, NULL);
    uint8_t out[32];
    int32_t rc = keyfold_parse_secret_key((const uint8_t *)ptr, (size_t)len, out);
    (*env)->ReleaseByteArrayElements(env, utf8Arr, ptr, JNI_ABORT);
    if (rc != KF_OK) { throw_crypto_error(env, rc); return NULL; }
    jbyteArray res = bytes_to_jbytearray(env, out, 32);
    memset(out, 0, sizeof(out));
    return res;
}

JNIEXPORT jbyteArray JNICALL
Java_app_keyfold_android_core_KeyfoldNative_generateRootKey(JNIEnv *env, jclass clazz) {
    (void)clazz;
    uint8_t out[32];
    int32_t rc = keyfold_generate_root_key(out);
    if (rc != KF_OK) { throw_crypto_error(env, rc); return NULL; }
    jbyteArray res = bytes_to_jbytearray(env, out, 32);
    memset(out, 0, sizeof(out));
    return res;
}

JNIEXPORT jbyteArray JNICALL
Java_app_keyfold_android_core_KeyfoldNative_generateVaultID(JNIEnv *env, jclass clazz) {
    (void)clazz;
    uint8_t out[16];
    int32_t rc = keyfold_generate_vault_id(out);
    if (rc != KF_OK) { throw_crypto_error(env, rc); return NULL; }
    return bytes_to_jbytearray(env, out, 16);
}

/* ---- Argon2id & Root Key Wrapping ---- */

JNIEXPORT jbyteArray JNICALL
Java_app_keyfold_android_core_KeyfoldNative_deriveUnlockKey(
    JNIEnv *env, jclass clazz,
    jbyteArray pwArr, jbyteArray skArr, jbyteArray saltArr,
    jint memKiB, jint iterations, jint lanes
) {
    (void)clazz;
    if (!pwArr || !skArr || !saltArr ||
        (*env)->GetArrayLength(env, skArr) != 32 ||
        (*env)->GetArrayLength(env, saltArr) != 16) {
        throw_crypto_error(env, KF_ERR_INVALID_LENGTH);
        return NULL;
    }
    jsize pwLen = (*env)->GetArrayLength(env, pwArr);
    jbyte *pw = (*env)->GetByteArrayElements(env, pwArr, NULL);
    jbyte *sk = (*env)->GetByteArrayElements(env, skArr, NULL);
    jbyte *salt = (*env)->GetByteArrayElements(env, saltArr, NULL);
    uint8_t out[32];
    int32_t rc = keyfold_derive_unlock_key(
        (const uint8_t *)pw, (size_t)pwLen,
        (const uint8_t *)sk, (const uint8_t *)salt,
        (uint32_t)memKiB, (uint32_t)iterations, (uint32_t)lanes,
        out
    );
    (*env)->ReleaseByteArrayElements(env, pwArr, pw, JNI_ABORT);
    (*env)->ReleaseByteArrayElements(env, skArr, sk, JNI_ABORT);
    (*env)->ReleaseByteArrayElements(env, saltArr, salt, JNI_ABORT);
    if (rc != KF_OK) { throw_crypto_error(env, rc); return NULL; }
    jbyteArray res = bytes_to_jbytearray(env, out, 32);
    memset(out, 0, sizeof(out));
    return res;
}

JNIEXPORT jbyteArray JNICALL
Java_app_keyfold_android_core_KeyfoldNative_wrapRootKey(
    JNIEnv *env, jclass clazz,
    jbyteArray rkArr, jbyteArray pwArr, jbyteArray skArr, jbyteArray vidArr,
    jint generation, jint memKiB, jint iterations, jint lanes
) {
    (void)clazz;
    if (!rkArr || !pwArr || !skArr || !vidArr ||
        (*env)->GetArrayLength(env, rkArr) != 32 ||
        (*env)->GetArrayLength(env, skArr) != 32 ||
        (*env)->GetArrayLength(env, vidArr) != 16) {
        throw_crypto_error(env, KF_ERR_INVALID_LENGTH);
        return NULL;
    }
    jsize pwLen = (*env)->GetArrayLength(env, pwArr);
    jbyte *rk = (*env)->GetByteArrayElements(env, rkArr, NULL);
    jbyte *pw = (*env)->GetByteArrayElements(env, pwArr, NULL);
    jbyte *sk = (*env)->GetByteArrayElements(env, skArr, NULL);
    jbyte *vid = (*env)->GetByteArrayElements(env, vidArr, NULL);
    KeyfoldBuffer out = {NULL, 0, 0};
    int32_t rc = keyfold_wrap_root_key(
        (const uint8_t *)rk,
        (const uint8_t *)pw, (size_t)pwLen,
        (const uint8_t *)sk, (const uint8_t *)vid,
        (uint32_t)generation, (uint32_t)memKiB, (uint32_t)iterations, (uint32_t)lanes,
        &out
    );
    (*env)->ReleaseByteArrayElements(env, rkArr, rk, JNI_ABORT);
    (*env)->ReleaseByteArrayElements(env, pwArr, pw, JNI_ABORT);
    (*env)->ReleaseByteArrayElements(env, skArr, sk, JNI_ABORT);
    (*env)->ReleaseByteArrayElements(env, vidArr, vid, JNI_ABORT);
    if (rc != KF_OK) { throw_crypto_error(env, rc); return NULL; }
    return buffer_to_jbytearray_and_free(env, out);
}

/* Returns 36 bytes: [32B root_key][4B big-endian generation] */
JNIEXPORT jbyteArray JNICALL
Java_app_keyfold_android_core_KeyfoldNative_unwrapRootKey(
    JNIEnv *env, jclass clazz,
    jbyteArray envArr, jbyteArray pwArr, jbyteArray skArr, jbyteArray vidArr
) {
    (void)clazz;
    if (!envArr || !pwArr || !skArr || !vidArr ||
        (*env)->GetArrayLength(env, skArr) != 32 ||
        (*env)->GetArrayLength(env, vidArr) != 16) {
        throw_crypto_error(env, KF_ERR_INVALID_LENGTH);
        return NULL;
    }
    jsize envLen = (*env)->GetArrayLength(env, envArr);
    jsize pwLen = (*env)->GetArrayLength(env, pwArr);
    jbyte *envBytes = (*env)->GetByteArrayElements(env, envArr, NULL);
    jbyte *pw = (*env)->GetByteArrayElements(env, pwArr, NULL);
    jbyte *sk = (*env)->GetByteArrayElements(env, skArr, NULL);
    jbyte *vid = (*env)->GetByteArrayElements(env, vidArr, NULL);
    uint8_t combined[36];
    uint32_t gen = 0;
    int32_t rc = keyfold_unwrap_root_key(
        (const uint8_t *)envBytes, (size_t)envLen,
        (const uint8_t *)pw, (size_t)pwLen,
        (const uint8_t *)sk, (const uint8_t *)vid,
        combined, &gen
    );
    (*env)->ReleaseByteArrayElements(env, envArr, envBytes, JNI_ABORT);
    (*env)->ReleaseByteArrayElements(env, pwArr, pw, JNI_ABORT);
    (*env)->ReleaseByteArrayElements(env, skArr, sk, JNI_ABORT);
    (*env)->ReleaseByteArrayElements(env, vidArr, vid, JNI_ABORT);
    if (rc != KF_OK) {
        memset(combined, 0, sizeof(combined));
        throw_crypto_error(env, rc);
        return NULL;
    }
    combined[32] = (uint8_t)((gen >> 24) & 0xFF);
    combined[33] = (uint8_t)((gen >> 16) & 0xFF);
    combined[34] = (uint8_t)((gen >> 8) & 0xFF);
    combined[35] = (uint8_t)(gen & 0xFF);
    jbyteArray res = bytes_to_jbytearray(env, combined, 36);
    memset(combined, 0, sizeof(combined));
    return res;
}

/* ---- Sealed Immutable Records ---- */

JNIEXPORT jobjectArray JNICALL
Java_app_keyfold_android_core_KeyfoldNative_sealItemRecord(
    JNIEnv *env, jclass clazz,
    jbyteArray rkArr, jbyteArray vidArr, jint generation,
    jbyteArray revArr, jbyteArray p1Arr, jbyteArray p2Arr,
    jbyteArray authorArr, jbyteArray ptArr
) {
    (void)clazz;
    if (!rkArr || !vidArr || !revArr || !authorArr || !ptArr ||
        (*env)->GetArrayLength(env, rkArr) != 32 ||
        (*env)->GetArrayLength(env, vidArr) != 16 ||
        (*env)->GetArrayLength(env, revArr) != 32 ||
        (*env)->GetArrayLength(env, authorArr) != 16) {
        throw_crypto_error(env, KF_ERR_INVALID_LENGTH);
        return NULL;
    }
    uint8_t pCount = 0;
    if (p1Arr != NULL) {
        if ((*env)->GetArrayLength(env, p1Arr) != 32) { throw_crypto_error(env, KF_ERR_INVALID_LENGTH); return NULL; }
        pCount = 1;
        if (p2Arr != NULL) {
            if ((*env)->GetArrayLength(env, p2Arr) != 32) { throw_crypto_error(env, KF_ERR_INVALID_LENGTH); return NULL; }
            pCount = 2;
        }
    }

    jbyte *rk = (*env)->GetByteArrayElements(env, rkArr, NULL);
    jbyte *vid = (*env)->GetByteArrayElements(env, vidArr, NULL);
    jbyte *rev = (*env)->GetByteArrayElements(env, revArr, NULL);
    jbyte *p1 = pCount >= 1 ? (*env)->GetByteArrayElements(env, p1Arr, NULL) : NULL;
    jbyte *p2 = pCount == 2 ? (*env)->GetByteArrayElements(env, p2Arr, NULL) : NULL;
    jbyte *author = (*env)->GetByteArrayElements(env, authorArr, NULL);
    jsize ptLen = (*env)->GetArrayLength(env, ptArr);
    jbyte *pt = (*env)->GetByteArrayElements(env, ptArr, NULL);

    KeyfoldBuffer outSealed = {NULL, 0, 0};
    uint8_t outObjId[32];
    int32_t rc = keyfold_seal_item_record(
        (const uint8_t *)rk, (const uint8_t *)vid, (uint32_t)generation,
        (const uint8_t *)rev, pCount,
        (const uint8_t *)p1, (const uint8_t *)p2,
        (const uint8_t *)author,
        (const uint8_t *)pt, (size_t)ptLen,
        &outSealed, outObjId
    );

    (*env)->ReleaseByteArrayElements(env, rkArr, rk, JNI_ABORT);
    (*env)->ReleaseByteArrayElements(env, vidArr, vid, JNI_ABORT);
    (*env)->ReleaseByteArrayElements(env, revArr, rev, JNI_ABORT);
    if (p1) (*env)->ReleaseByteArrayElements(env, p1Arr, p1, JNI_ABORT);
    if (p2) (*env)->ReleaseByteArrayElements(env, p2Arr, p2, JNI_ABORT);
    (*env)->ReleaseByteArrayElements(env, authorArr, author, JNI_ABORT);
    (*env)->ReleaseByteArrayElements(env, ptArr, pt, JNI_ABORT);

    if (rc != KF_OK) { throw_crypto_error(env, rc); return NULL; }

    jclass byteArrCls = (*env)->FindClass(env, "[B");
    jobjectArray result = (*env)->NewObjectArray(env, 2, byteArrCls, NULL);
    (*env)->SetObjectArrayElement(env, result, 0, buffer_to_jbytearray_and_free(env, outSealed));
    (*env)->SetObjectArrayElement(env, result, 1, bytes_to_jbytearray(env, outObjId, 32));
    return result;
}

JNIEXPORT jobjectArray JNICALL
Java_app_keyfold_android_core_KeyfoldNative_openItemRecord(
    JNIEnv *env, jclass clazz,
    jbyteArray rkArr, jbyteArray vidArr, jint generation, jbyteArray sealedArr
) {
    (void)clazz;
    if (!rkArr || !vidArr || !sealedArr ||
        (*env)->GetArrayLength(env, rkArr) != 32 ||
        (*env)->GetArrayLength(env, vidArr) != 16) {
        throw_crypto_error(env, KF_ERR_INVALID_LENGTH);
        return NULL;
    }
    jbyte *rk = (*env)->GetByteArrayElements(env, rkArr, NULL);
    jbyte *vid = (*env)->GetByteArrayElements(env, vidArr, NULL);
    jsize sealedLen = (*env)->GetArrayLength(env, sealedArr);
    jbyte *sealed = (*env)->GetByteArrayElements(env, sealedArr, NULL);

    KeyfoldBuffer outPt = {NULL, 0, 0};
    uint8_t outRev[32];
    uint8_t outAuthor[16];
    int32_t rc = keyfold_open_item_record(
        (const uint8_t *)rk, (const uint8_t *)vid, (uint32_t)generation,
        (const uint8_t *)sealed, (size_t)sealedLen,
        &outPt, outRev, outAuthor
    );

    (*env)->ReleaseByteArrayElements(env, rkArr, rk, JNI_ABORT);
    (*env)->ReleaseByteArrayElements(env, vidArr, vid, JNI_ABORT);
    (*env)->ReleaseByteArrayElements(env, sealedArr, sealed, JNI_ABORT);

    if (rc != KF_OK) { throw_crypto_error(env, rc); return NULL; }

    jclass byteArrCls = (*env)->FindClass(env, "[B");
    jobjectArray result = (*env)->NewObjectArray(env, 3, byteArrCls, NULL);
    (*env)->SetObjectArrayElement(env, result, 0, buffer_to_jbytearray_and_free(env, outPt));
    (*env)->SetObjectArrayElement(env, result, 1, bytes_to_jbytearray(env, outRev, 32));
    (*env)->SetObjectArrayElement(env, result, 2, bytes_to_jbytearray(env, outAuthor, 16));
    return result;
}

/* ---- ML-DSA-65 (FIPS 204) ---- */

JNIEXPORT jobjectArray JNICALL
Java_app_keyfold_android_core_KeyfoldNative_generateMlDsa65KeyPair(JNIEnv *env, jclass clazz) {
    (void)clazz;
    uint8_t seed[32];
    KeyfoldBuffer pk = {NULL, 0, 0};
    int32_t rc = keyfold_mldsa65_keygen(seed, &pk);
    if (rc != KF_OK) { throw_crypto_error(env, rc); return NULL; }
    jclass byteArrCls = (*env)->FindClass(env, "[B");
    jobjectArray result = (*env)->NewObjectArray(env, 2, byteArrCls, NULL);
    (*env)->SetObjectArrayElement(env, result, 0, bytes_to_jbytearray(env, seed, 32));
    (*env)->SetObjectArrayElement(env, result, 1, buffer_to_jbytearray_and_free(env, pk));
    memset(seed, 0, sizeof(seed));
    return result;
}

JNIEXPORT jbyteArray JNICALL
Java_app_keyfold_android_core_KeyfoldNative_signMlDsa65(
    JNIEnv *env, jclass clazz,
    jbyteArray seedArr, jbyteArray ctxArr, jbyteArray msgArr
) {
    (void)clazz;
    if (!seedArr || !ctxArr || !msgArr || (*env)->GetArrayLength(env, seedArr) != 32) {
        throw_crypto_error(env, KF_ERR_INVALID_LENGTH);
        return NULL;
    }
    jbyte *seed = (*env)->GetByteArrayElements(env, seedArr, NULL);
    jsize ctxLen = (*env)->GetArrayLength(env, ctxArr);
    jbyte *ctx = (*env)->GetByteArrayElements(env, ctxArr, NULL);
    jsize msgLen = (*env)->GetArrayLength(env, msgArr);
    jbyte *msg = (*env)->GetByteArrayElements(env, msgArr, NULL);
    KeyfoldBuffer sig = {NULL, 0, 0};
    int32_t rc = keyfold_mldsa65_sign(
        (const uint8_t *)seed,
        (const uint8_t *)ctx, (size_t)ctxLen,
        (const uint8_t *)msg, (size_t)msgLen,
        &sig
    );
    (*env)->ReleaseByteArrayElements(env, seedArr, seed, JNI_ABORT);
    (*env)->ReleaseByteArrayElements(env, ctxArr, ctx, JNI_ABORT);
    (*env)->ReleaseByteArrayElements(env, msgArr, msg, JNI_ABORT);
    if (rc != KF_OK) { throw_crypto_error(env, rc); return NULL; }
    return buffer_to_jbytearray_and_free(env, sig);
}

JNIEXPORT jboolean JNICALL
Java_app_keyfold_android_core_KeyfoldNative_verifyMlDsa65(
    JNIEnv *env, jclass clazz,
    jbyteArray pkArr, jbyteArray ctxArr, jbyteArray msgArr, jbyteArray sigArr
) {
    (void)clazz;
    if (!pkArr || !ctxArr || !msgArr || !sigArr) return JNI_FALSE;
    jsize pkLen = (*env)->GetArrayLength(env, pkArr);
    jbyte *pk = (*env)->GetByteArrayElements(env, pkArr, NULL);
    jsize ctxLen = (*env)->GetArrayLength(env, ctxArr);
    jbyte *ctx = (*env)->GetByteArrayElements(env, ctxArr, NULL);
    jsize msgLen = (*env)->GetArrayLength(env, msgArr);
    jbyte *msg = (*env)->GetByteArrayElements(env, msgArr, NULL);
    jsize sigLen = (*env)->GetArrayLength(env, sigArr);
    jbyte *sig = (*env)->GetByteArrayElements(env, sigArr, NULL);

    int32_t rc = keyfold_mldsa65_verify(
        (const uint8_t *)pk, (size_t)pkLen,
        (const uint8_t *)ctx, (size_t)ctxLen,
        (const uint8_t *)msg, (size_t)msgLen,
        (const uint8_t *)sig, (size_t)sigLen
    );
    (*env)->ReleaseByteArrayElements(env, pkArr, pk, JNI_ABORT);
    (*env)->ReleaseByteArrayElements(env, ctxArr, ctx, JNI_ABORT);
    (*env)->ReleaseByteArrayElements(env, msgArr, msg, JNI_ABORT);
    (*env)->ReleaseByteArrayElements(env, sigArr, sig, JNI_ABORT);
    return rc == KF_OK ? JNI_TRUE : JNI_FALSE;
}

/* ---- X-Wing HPKE & Session Fingerprint ---- */

JNIEXPORT jobjectArray JNICALL
Java_app_keyfold_android_core_KeyfoldNative_generateXWingKeyPair(JNIEnv *env, jclass clazz) {
    (void)clazz;
    uint8_t seed[32];
    uint8_t pk[1216];
    int32_t rc = keyfold_xwing_keygen(seed, pk);
    if (rc != KF_OK) { throw_crypto_error(env, rc); return NULL; }
    jclass byteArrCls = (*env)->FindClass(env, "[B");
    jobjectArray result = (*env)->NewObjectArray(env, 2, byteArrCls, NULL);
    (*env)->SetObjectArrayElement(env, result, 0, bytes_to_jbytearray(env, seed, 32));
    (*env)->SetObjectArrayElement(env, result, 1, bytes_to_jbytearray(env, pk, 1216));
    memset(seed, 0, sizeof(seed));
    return result;
}

JNIEXPORT jobjectArray JNICALL
Java_app_keyfold_android_core_KeyfoldNative_sealXWingHPKE(
    JNIEnv *env, jclass clazz,
    jbyteArray pkArr, jbyteArray infoArr, jbyteArray aadArr, jbyteArray ptArr
) {
    (void)clazz;
    if (!pkArr || !infoArr || !aadArr || !ptArr || (*env)->GetArrayLength(env, pkArr) != 1216) {
        throw_crypto_error(env, KF_ERR_INVALID_LENGTH);
        return NULL;
    }
    jbyte *pk = (*env)->GetByteArrayElements(env, pkArr, NULL);
    jsize infoLen = (*env)->GetArrayLength(env, infoArr);
    jbyte *info = (*env)->GetByteArrayElements(env, infoArr, NULL);
    jsize aadLen = (*env)->GetArrayLength(env, aadArr);
    jbyte *aad = (*env)->GetByteArrayElements(env, aadArr, NULL);
    jsize ptLen = (*env)->GetArrayLength(env, ptArr);
    jbyte *pt = (*env)->GetByteArrayElements(env, ptArr, NULL);

    uint8_t enc[1120];
    KeyfoldBuffer ct = {NULL, 0, 0};
    int32_t rc = keyfold_xwing_hpke_seal(
        (const uint8_t *)pk,
        (const uint8_t *)info, (size_t)infoLen,
        (const uint8_t *)aad, (size_t)aadLen,
        (const uint8_t *)pt, (size_t)ptLen,
        enc, &ct
    );
    (*env)->ReleaseByteArrayElements(env, pkArr, pk, JNI_ABORT);
    (*env)->ReleaseByteArrayElements(env, infoArr, info, JNI_ABORT);
    (*env)->ReleaseByteArrayElements(env, aadArr, aad, JNI_ABORT);
    (*env)->ReleaseByteArrayElements(env, ptArr, pt, JNI_ABORT);
    if (rc != KF_OK) { throw_crypto_error(env, rc); return NULL; }

    jclass byteArrCls = (*env)->FindClass(env, "[B");
    jobjectArray result = (*env)->NewObjectArray(env, 2, byteArrCls, NULL);
    (*env)->SetObjectArrayElement(env, result, 0, bytes_to_jbytearray(env, enc, 1120));
    (*env)->SetObjectArrayElement(env, result, 1, buffer_to_jbytearray_and_free(env, ct));
    return result;
}

JNIEXPORT jbyteArray JNICALL
Java_app_keyfold_android_core_KeyfoldNative_openXWingHPKE(
    JNIEnv *env, jclass clazz,
    jbyteArray seedArr, jbyteArray encArr, jbyteArray infoArr, jbyteArray aadArr, jbyteArray ctArr
) {
    (void)clazz;
    if (!seedArr || !encArr || !infoArr || !aadArr || !ctArr ||
        (*env)->GetArrayLength(env, seedArr) != 32 ||
        (*env)->GetArrayLength(env, encArr) != 1120) {
        throw_crypto_error(env, KF_ERR_INVALID_LENGTH);
        return NULL;
    }
    jbyte *seed = (*env)->GetByteArrayElements(env, seedArr, NULL);
    jbyte *enc = (*env)->GetByteArrayElements(env, encArr, NULL);
    jsize infoLen = (*env)->GetArrayLength(env, infoArr);
    jbyte *info = (*env)->GetByteArrayElements(env, infoArr, NULL);
    jsize aadLen = (*env)->GetArrayLength(env, aadArr);
    jbyte *aad = (*env)->GetByteArrayElements(env, aadArr, NULL);
    jsize ctLen = (*env)->GetArrayLength(env, ctArr);
    jbyte *ct = (*env)->GetByteArrayElements(env, ctArr, NULL);

    KeyfoldBuffer pt = {NULL, 0, 0};
    int32_t rc = keyfold_xwing_hpke_open(
        (const uint8_t *)seed, (const uint8_t *)enc,
        (const uint8_t *)info, (size_t)infoLen,
        (const uint8_t *)aad, (size_t)aadLen,
        (const uint8_t *)ct, (size_t)ctLen,
        &pt
    );
    (*env)->ReleaseByteArrayElements(env, seedArr, seed, JNI_ABORT);
    (*env)->ReleaseByteArrayElements(env, encArr, enc, JNI_ABORT);
    (*env)->ReleaseByteArrayElements(env, infoArr, info, JNI_ABORT);
    (*env)->ReleaseByteArrayElements(env, aadArr, aad, JNI_ABORT);
    (*env)->ReleaseByteArrayElements(env, ctArr, ct, JNI_ABORT);
    if (rc != KF_OK) { throw_crypto_error(env, rc); return NULL; }
    return buffer_to_jbytearray_and_free(env, pt);
}

JNIEXPORT jstring JNICALL
Java_app_keyfold_android_core_KeyfoldNative_sessionFingerprint(
    JNIEnv *env, jclass clazz,
    jbyteArray senderPkArr, jbyteArray receiverPkArr,
    jbyteArray challengeArr, jbyteArray vidArr,
    jint generation, jlong expiresAt
) {
    (void)clazz;
    if (!senderPkArr || !receiverPkArr || !challengeArr || !vidArr ||
        (*env)->GetArrayLength(env, challengeArr) != 32 ||
        (*env)->GetArrayLength(env, vidArr) != 16) {
        throw_crypto_error(env, KF_ERR_INVALID_LENGTH);
        return NULL;
    }
    jsize sLen = (*env)->GetArrayLength(env, senderPkArr);
    jbyte *sPk = (*env)->GetByteArrayElements(env, senderPkArr, NULL);
    jsize rLen = (*env)->GetArrayLength(env, receiverPkArr);
    jbyte *rPk = (*env)->GetByteArrayElements(env, receiverPkArr, NULL);
    jbyte *ch = (*env)->GetByteArrayElements(env, challengeArr, NULL);
    jbyte *vid = (*env)->GetByteArrayElements(env, vidArr, NULL);

    KeyfoldBuffer out = {NULL, 0, 0};
    int32_t rc = keyfold_session_fingerprint(
        (const uint8_t *)sPk, (size_t)sLen,
        (const uint8_t *)rPk, (size_t)rLen,
        (const uint8_t *)ch, (const uint8_t *)vid,
        (uint32_t)generation, (uint64_t)expiresAt,
        &out
    );
    (*env)->ReleaseByteArrayElements(env, senderPkArr, sPk, JNI_ABORT);
    (*env)->ReleaseByteArrayElements(env, receiverPkArr, rPk, JNI_ABORT);
    (*env)->ReleaseByteArrayElements(env, challengeArr, ch, JNI_ABORT);
    (*env)->ReleaseByteArrayElements(env, vidArr, vid, JNI_ABORT);
    if (rc != KF_OK) { throw_crypto_error(env, rc); return NULL; }
    return buffer_to_jstring_and_free(env, out);
}

/* ---- Password Generator & TOTP ---- */

JNIEXPORT jstring JNICALL
Java_app_keyfold_android_core_KeyfoldNative_generatePassword(JNIEnv *env, jclass clazz, jint length, jboolean includeSymbols) {
    (void)clazz;
    KeyfoldBuffer out = {NULL, 0, 0};
    int32_t rc = keyfold_generate_password((size_t)length, includeSymbols == JNI_TRUE, &out);
    if (rc != KF_OK) { throw_crypto_error(env, rc); return NULL; }
    return buffer_to_jstring_and_free(env, out);
}

JNIEXPORT jstring JNICALL
Java_app_keyfold_android_core_KeyfoldNative_generatePassphrase(JNIEnv *env, jclass clazz, jint wordCount) {
    (void)clazz;
    KeyfoldBuffer out = {NULL, 0, 0};
    int32_t rc = keyfold_generate_passphrase((size_t)wordCount, &out);
    if (rc != KF_OK) { throw_crypto_error(env, rc); return NULL; }
    return buffer_to_jstring_and_free(env, out);
}

/* Returns level | missing characters << 8. */
JNIEXPORT jint JNICALL
Java_app_keyfold_android_core_KeyfoldNative_assessMasterPassword(
    JNIEnv *env, jclass clazz, jbyteArray passwordArr, jbyteArray identityArr
) {
    (void)clazz;
    jbyte *password = (*env)->GetByteArrayElements(env, passwordArr, NULL);
    jbyte *identity = (*env)->GetByteArrayElements(env, identityArr, NULL);
    uint32_t missing = 0;
    int32_t level = -1;
    if (password != NULL && identity != NULL) {
        level = keyfold_master_password_assess(
            (const uint8_t *)password, (size_t)(*env)->GetArrayLength(env, passwordArr),
            (const uint8_t *)identity, (size_t)(*env)->GetArrayLength(env, identityArr), &missing);
    }
    if (password != NULL) { (*env)->ReleaseByteArrayElements(env, passwordArr, password, JNI_ABORT); }
    if (identity != NULL) { (*env)->ReleaseByteArrayElements(env, identityArr, identity, JNI_ABORT); }
    if (level < 0) {
        if (!(*env)->ExceptionCheck(env)) { throw_crypto_error(env, level); }
        return 0;
    }
    return (jint)(missing << 8) | (jint)level;
}

JNIEXPORT jstring JNICALL
Java_app_keyfold_android_core_KeyfoldNative_suggestMasterPassword(JNIEnv *env, jclass clazz) {
    (void)clazz;
    KeyfoldBuffer out = {NULL, 0, 0};
    int32_t rc = keyfold_master_password_suggest(&out);
    if (rc != KF_OK) { throw_crypto_error(env, rc); return NULL; }
    return buffer_to_jstring_and_free(env, out);
}

/* Returns "<digits>|<remainingSeconds>" */
JNIEXPORT jstring JNICALL
Java_app_keyfold_android_core_KeyfoldNative_computeTotpRaw(
    JNIEnv *env, jclass clazz,
    jbyteArray secretArr, jlong unixTs, jlong period, jboolean useSha256
) {
    (void)clazz;
    if (!secretArr) { throw_crypto_error(env, KF_ERR_INVALID_TOTP); return NULL; }
    jsize len = (*env)->GetArrayLength(env, secretArr);
    jbyte *ptr = (*env)->GetByteArrayElements(env, secretArr, NULL);
    KeyfoldBuffer digits = {NULL, 0, 0};
    uint32_t rem = 0;
    int32_t rc = keyfold_compute_totp(
        (const uint8_t *)ptr, (size_t)len,
        (uint64_t)unixTs, (uint64_t)period,
        useSha256 == JNI_TRUE ? 1 : 0,
        &digits, &rem
    );
    (*env)->ReleaseByteArrayElements(env, secretArr, ptr, JNI_ABORT);
    if (rc != KF_OK) { throw_crypto_error(env, rc); return NULL; }

    char combined[64];
    size_t dlen = digits.len < 32 ? digits.len : 32;
    if (digits.ptr != NULL && dlen > 0) {
        memcpy(combined, digits.ptr, dlen);
    }
    combined[dlen] = '|';
    /* Simple uint32 to ASCII */
    uint32_t v = rem;
    char num[16];
    int nlen = 0;
    if (v == 0) {
        num[nlen++] = '0';
    } else {
        while (v > 0 && nlen < 15) {
            num[nlen++] = (char)('0' + (v % 10));
            v /= 10;
        }
    }
    for (int i = 0; i < nlen; i++) {
        combined[dlen + 1 + i] = num[nlen - 1 - i];
    }
    combined[dlen + 1 + nlen] = '\0';
    keyfold_buffer_free(digits);
    return (*env)->NewStringUTF(env, combined);
}

/* ---- Sync History DAG (`keyfold_sync`) ---- */

JNIEXPORT jlong JNICALL
Java_app_keyfold_android_core_KeyfoldNative_historyNew(JNIEnv *env, jclass clazz, jbyteArray scopeArr, jbyteArray cpArr) {
    (void)clazz;
    if (!scopeArr || !cpArr ||
        (*env)->GetArrayLength(env, scopeArr) != 32 ||
        (*env)->GetArrayLength(env, cpArr) != 32) {
        throw_crypto_error(env, KF_ERR_INVALID_LENGTH);
        return 0;
    }
    jbyte *sc = (*env)->GetByteArrayElements(env, scopeArr, NULL);
    jbyte *cp = (*env)->GetByteArrayElements(env, cpArr, NULL);
    KeyfoldHistoryHandle *h = keyfold_history_new((const uint8_t *)sc, (const uint8_t *)cp);
    (*env)->ReleaseByteArrayElements(env, scopeArr, sc, JNI_ABORT);
    (*env)->ReleaseByteArrayElements(env, cpArr, cp, JNI_ABORT);
    return (jlong)(uintptr_t)h;
}

JNIEXPORT void JNICALL
Java_app_keyfold_android_core_KeyfoldNative_historyFree(JNIEnv *env, jclass clazz, jlong handle) {
    (void)env; (void)clazz;
    if (handle != 0) {
        keyfold_history_free((KeyfoldHistoryHandle *)(uintptr_t)handle);
    }
}

JNIEXPORT jint JNICALL
Java_app_keyfold_android_core_KeyfoldNative_historyObserve(
    JNIEnv *env, jclass clazz,
    jlong handle, jbyteArray scopeArr, jbyteArray revArr,
    jbyteArray p1Arr, jbyteArray p2Arr, jbyteArray outMissingArr
) {
    (void)clazz;
    if (handle == 0 || !scopeArr || !revArr || !p1Arr ||
        (*env)->GetArrayLength(env, scopeArr) != 32 ||
        (*env)->GetArrayLength(env, revArr) != 32 ||
        (*env)->GetArrayLength(env, p1Arr) != 32) {
        return KF_ERR_INVALID_LENGTH;
    }
    uint8_t pCount = 1;
    if (p2Arr != NULL) {
        if ((*env)->GetArrayLength(env, p2Arr) != 32) return KF_ERR_INVALID_LENGTH;
        pCount = 2;
    }
    jbyte *sc = (*env)->GetByteArrayElements(env, scopeArr, NULL);
    jbyte *rev = (*env)->GetByteArrayElements(env, revArr, NULL);
    jbyte *p1 = (*env)->GetByteArrayElements(env, p1Arr, NULL);
    jbyte *p2 = pCount == 2 ? (*env)->GetByteArrayElements(env, p2Arr, NULL) : NULL;
    uint8_t missing[32];
    memset(missing, 0, sizeof(missing));

    int32_t rc = keyfold_history_observe(
        (KeyfoldHistoryHandle *)(uintptr_t)handle,
        (const uint8_t *)sc, (const uint8_t *)rev,
        pCount, (const uint8_t *)p1, (const uint8_t *)p2,
        missing
    );
    (*env)->ReleaseByteArrayElements(env, scopeArr, sc, JNI_ABORT);
    (*env)->ReleaseByteArrayElements(env, revArr, rev, JNI_ABORT);
    (*env)->ReleaseByteArrayElements(env, p1Arr, p1, JNI_ABORT);
    if (p2) (*env)->ReleaseByteArrayElements(env, p2Arr, p2, JNI_ABORT);

    if (rc == KF_HIST_MISSING_PARENT && outMissingArr != NULL && (*env)->GetArrayLength(env, outMissingArr) == 32) {
        (*env)->SetByteArrayRegion(env, outMissingArr, 0, 32, (const jbyte *)missing);
    }
    return (jint)rc;
}

JNIEXPORT jbyteArray JNICALL
Java_app_keyfold_android_core_KeyfoldNative_historyHeads(JNIEnv *env, jclass clazz, jlong handle) {
    (void)clazz;
    if (handle == 0) { throw_crypto_error(env, KF_ERR_NULL_POINTER); return NULL; }
    KeyfoldBuffer out = {NULL, 0, 0};
    int32_t rc = keyfold_history_heads((const KeyfoldHistoryHandle *)(uintptr_t)handle, &out);
    if (rc != KF_OK) { throw_crypto_error(env, rc); return NULL; }
    return buffer_to_jbytearray_and_free(env, out);
}

/* ---- Cross-Platform KFS1 Wire Protocol & Scope Helpers ---- */

JNIEXPORT jbyteArray JNICALL
Java_app_keyfold_android_core_KeyfoldNative_wireEncodeFrame(
    JNIEnv *env, jclass clazz,
    jbyteArray headerArr, jbyteArray payloadArr
) {
    (void)clazz;
    if (!headerArr) { throw_crypto_error(env, KF_ERR_NULL_POINTER); return NULL; }
    jsize hLen = (*env)->GetArrayLength(env, headerArr);
    jbyte *hPtr = (*env)->GetByteArrayElements(env, headerArr, NULL);
    jsize pLen = payloadArr ? (*env)->GetArrayLength(env, payloadArr) : 0;
    jbyte *pPtr = (payloadArr && pLen > 0) ? (*env)->GetByteArrayElements(env, payloadArr, NULL) : NULL;

    KeyfoldBuffer out = {NULL, 0, 0};
    int32_t rc = keyfold_wire_encode_frame(
        (const uint8_t *)hPtr, (size_t)hLen,
        (const uint8_t *)pPtr, (size_t)pLen,
        &out
    );
    (*env)->ReleaseByteArrayElements(env, headerArr, hPtr, JNI_ABORT);
    if (pPtr) (*env)->ReleaseByteArrayElements(env, payloadArr, pPtr, JNI_ABORT);
    if (rc != KF_OK) { throw_crypto_error(env, rc); return NULL; }
    return buffer_to_jbytearray_and_free(env, out);
}

JNIEXPORT jobjectArray JNICALL
Java_app_keyfold_android_core_KeyfoldNative_wireDecodeFrame(JNIEnv *env, jclass clazz, jbyteArray bodyArr) {
    (void)clazz;
    if (!bodyArr) { throw_crypto_error(env, KF_ERR_NULL_POINTER); return NULL; }
    jsize bLen = (*env)->GetArrayLength(env, bodyArr);
    jbyte *bPtr = (*env)->GetByteArrayElements(env, bodyArr, NULL);
    KeyfoldBuffer hdr = {NULL, 0, 0};
    KeyfoldBuffer pay = {NULL, 0, 0};
    int32_t rc = keyfold_wire_decode_frame((const uint8_t *)bPtr, (size_t)bLen, &hdr, &pay);
    (*env)->ReleaseByteArrayElements(env, bodyArr, bPtr, JNI_ABORT);
    if (rc != KF_OK) { throw_crypto_error(env, rc); return NULL; }

    jclass byteArrCls = (*env)->FindClass(env, "[B");
    jobjectArray result = (*env)->NewObjectArray(env, 2, byteArrCls, NULL);
    (*env)->SetObjectArrayElement(env, result, 0, buffer_to_jbytearray_and_free(env, hdr));
    (*env)->SetObjectArrayElement(env, result, 1, buffer_to_jbytearray_and_free(env, pay));
    return result;
}

JNIEXPORT jbyteArray JNICALL
Java_app_keyfold_android_core_KeyfoldNative_pairingBuildAad(JNIEnv *env, jclass clazz, jbyteArray nonceArr) {
    (void)clazz;
    if (!nonceArr || (*env)->GetArrayLength(env, nonceArr) != 16) {
        throw_crypto_error(env, KF_ERR_INVALID_LENGTH);
        return NULL;
    }
    jbyte *nonce = (*env)->GetByteArrayElements(env, nonceArr, NULL);
    KeyfoldBuffer out = {NULL, 0, 0};
    int32_t rc = keyfold_pairing_build_aad((const uint8_t *)nonce, &out);
    (*env)->ReleaseByteArrayElements(env, nonceArr, nonce, JNI_ABORT);
    if (rc != KF_OK) { throw_crypto_error(env, rc); return NULL; }
    return buffer_to_jbytearray_and_free(env, out);
}

JNIEXPORT jbyteArray JNICALL
Java_app_keyfold_android_core_KeyfoldNative_syncComputeScope(JNIEnv *env, jclass clazz, jbyteArray vidArr, jint generation) {
    (void)clazz;
    if (!vidArr || (*env)->GetArrayLength(env, vidArr) != 16) {
        throw_crypto_error(env, KF_ERR_INVALID_LENGTH);
        return NULL;
    }
    jbyte *vid = (*env)->GetByteArrayElements(env, vidArr, NULL);
    uint8_t out[32];
    int32_t rc = keyfold_sync_compute_scope((const uint8_t *)vid, (uint32_t)generation, out);
    (*env)->ReleaseByteArrayElements(env, vidArr, vid, JNI_ABORT);
    if (rc != KF_OK) { throw_crypto_error(env, rc); return NULL; }
    return bytes_to_jbytearray(env, out, 32);
}

/* ---- WebAuthn / FIDO2 Synced Passkeys ---- */

JNIEXPORT jobjectArray JNICALL
Java_app_keyfold_android_core_KeyfoldNative_passkeyCreate(
    JNIEnv *env,
    jclass clazz,
    jbyteArray rpIdArr,
    jboolean userVerified
) {
    (void)clazz;
    if (!rpIdArr) { throw_crypto_error(env, KF_ERR_NULL_POINTER); return NULL; }
    jsize rpLen = (*env)->GetArrayLength(env, rpIdArr);
    jbyte *rpBytes = (*env)->GetByteArrayElements(env, rpIdArr, NULL);

    KeyfoldBuffer outCredId = {NULL, 0, 0};
    KeyfoldBuffer outPkcs8 = {NULL, 0, 0};
    KeyfoldBuffer outAuthData = {NULL, 0, 0};
    KeyfoldBuffer outAttObj = {NULL, 0, 0};
    KeyfoldBuffer outSpki = {NULL, 0, 0};

    int32_t rc = keyfold_passkey_create(
        (const uint8_t *)rpBytes, (size_t)rpLen, userVerified == JNI_TRUE,
        &outCredId, &outPkcs8, &outAuthData, &outAttObj, &outSpki
    );
    (*env)->ReleaseByteArrayElements(env, rpIdArr, rpBytes, JNI_ABORT);
    if (rc != KF_OK) {
        keyfold_buffer_free(outCredId);
        keyfold_buffer_free(outPkcs8);
        keyfold_buffer_free(outAuthData);
        keyfold_buffer_free(outAttObj);
        keyfold_buffer_free(outSpki);
        throw_crypto_error(env, rc);
        return NULL;
    }

    jclass byteArrCls = (*env)->FindClass(env, "[B");
    jobjectArray result = (*env)->NewObjectArray(env, 5, byteArrCls, NULL);
    (*env)->SetObjectArrayElement(env, result, 0, buffer_to_jbytearray_and_free(env, outCredId));
    (*env)->SetObjectArrayElement(env, result, 1, buffer_to_jbytearray_and_free(env, outPkcs8));
    (*env)->SetObjectArrayElement(env, result, 2, buffer_to_jbytearray_and_free(env, outAuthData));
    (*env)->SetObjectArrayElement(env, result, 3, buffer_to_jbytearray_and_free(env, outAttObj));
    (*env)->SetObjectArrayElement(env, result, 4, buffer_to_jbytearray_and_free(env, outSpki));
    return result;
}

JNIEXPORT jobjectArray JNICALL
Java_app_keyfold_android_core_KeyfoldNative_passkeySignAssertion(
    JNIEnv *env,
    jclass clazz,
    jbyteArray pkcs8Arr,
    jbyteArray rpIdArr,
    jbyteArray clientDataHashArr,
    jboolean userVerified
) {
    (void)clazz;
    if (!pkcs8Arr || !rpIdArr || !clientDataHashArr || (*env)->GetArrayLength(env, clientDataHashArr) != 32) {
        throw_crypto_error(env, KF_ERR_INVALID_LENGTH);
        return NULL;
    }
    jsize pkcs8Len = (*env)->GetArrayLength(env, pkcs8Arr);
    jsize rpLen = (*env)->GetArrayLength(env, rpIdArr);
    jbyte *pkcs8 = (*env)->GetByteArrayElements(env, pkcs8Arr, NULL);
    jbyte *rp = (*env)->GetByteArrayElements(env, rpIdArr, NULL);
    jbyte *cdh = (*env)->GetByteArrayElements(env, clientDataHashArr, NULL);

    KeyfoldBuffer outAuthData = {NULL, 0, 0};
    KeyfoldBuffer outSigDer = {NULL, 0, 0};
    int32_t rc = keyfold_passkey_sign_assertion(
        (const uint8_t *)pkcs8, (size_t)pkcs8Len,
        (const uint8_t *)rp, (size_t)rpLen,
        (const uint8_t *)cdh,
        userVerified == JNI_TRUE,
        &outAuthData, &outSigDer
    );
    (*env)->ReleaseByteArrayElements(env, pkcs8Arr, pkcs8, JNI_ABORT);
    (*env)->ReleaseByteArrayElements(env, rpIdArr, rp, JNI_ABORT);
    (*env)->ReleaseByteArrayElements(env, clientDataHashArr, cdh, JNI_ABORT);

    if (rc != KF_OK) {
        keyfold_buffer_free(outAuthData);
        keyfold_buffer_free(outSigDer);
        throw_crypto_error(env, rc);
        return NULL;
    }

    jclass byteArrCls = (*env)->FindClass(env, "[B");
    jobjectArray result = (*env)->NewObjectArray(env, 2, byteArrCls, NULL);
    (*env)->SetObjectArrayElement(env, result, 0, buffer_to_jbytearray_and_free(env, outAuthData));
    (*env)->SetObjectArrayElement(env, result, 1, buffer_to_jbytearray_and_free(env, outSigDer));
    return result;
}

JNIEXPORT jstring JNICALL
Java_app_keyfold_android_core_KeyfoldNative_passkeyValidateRpId(
    JNIEnv *env,
    jclass clazz,
    jbyteArray rpIdArr,
    jbyteArray originHostArr
) {
    (void)clazz;
    if (!rpIdArr || !originHostArr) { throw_crypto_error(env, KF_ERR_NULL_POINTER); return NULL; }
    jsize rpLen = (*env)->GetArrayLength(env, rpIdArr);
    jsize hostLen = (*env)->GetArrayLength(env, originHostArr);
    jbyte *rp = (*env)->GetByteArrayElements(env, rpIdArr, NULL);
    jbyte *host = (*env)->GetByteArrayElements(env, originHostArr, NULL);

    KeyfoldBuffer outNorm = {NULL, 0, 0};
    int32_t rc = keyfold_passkey_validate_rp_id(
        (const uint8_t *)rp, (size_t)rpLen,
        (const uint8_t *)host, (size_t)hostLen,
        &outNorm
    );
    (*env)->ReleaseByteArrayElements(env, rpIdArr, rp, JNI_ABORT);
    (*env)->ReleaseByteArrayElements(env, originHostArr, host, JNI_ABORT);
    if (rc != KF_OK) { throw_crypto_error(env, rc); return NULL; }
    return buffer_to_jstring_and_free(env, outNorm);
}

JNIEXPORT jobjectArray JNICALL
Java_app_keyfold_android_core_KeyfoldNative_passkeyValidateWebOrigin(
    JNIEnv *env,
    jclass clazz,
    jbyteArray originArr,
    jbyteArray originHostArr,
    jbyteArray rpIdArr
) {
    (void)clazz;
    if (!originArr || !originHostArr || !rpIdArr) {
        throw_crypto_error(env, KF_ERR_NULL_POINTER);
        return NULL;
    }
    jsize origLen = (*env)->GetArrayLength(env, originArr);
    jsize hostLen = (*env)->GetArrayLength(env, originHostArr);
    jsize rpLen = (*env)->GetArrayLength(env, rpIdArr);
    jbyte *orig = (*env)->GetByteArrayElements(env, originArr, NULL);
    jbyte *host = (*env)->GetByteArrayElements(env, originHostArr, NULL);
    jbyte *rp = (*env)->GetByteArrayElements(env, rpIdArr, NULL);

    KeyfoldBuffer outRp = {NULL, 0, 0};
    KeyfoldBuffer outOrigin = {NULL, 0, 0};
    int32_t rc = keyfold_passkey_validate_web_origin(
        (const uint8_t *)orig, (size_t)origLen,
        (const uint8_t *)host, (size_t)hostLen,
        (const uint8_t *)rp, (size_t)rpLen,
        &outRp,
        &outOrigin
    );
    (*env)->ReleaseByteArrayElements(env, originArr, orig, JNI_ABORT);
    (*env)->ReleaseByteArrayElements(env, originHostArr, host, JNI_ABORT);
    (*env)->ReleaseByteArrayElements(env, rpIdArr, rp, JNI_ABORT);
    if (rc != KF_OK) {
        keyfold_buffer_free(outRp);
        keyfold_buffer_free(outOrigin);
        throw_crypto_error(env, rc);
        return NULL;
    }
    jclass strCls = (*env)->FindClass(env, "java/lang/String");
    jobjectArray result = (*env)->NewObjectArray(env, 2, strCls, NULL);
    if (!result) {
        keyfold_buffer_free(outRp);
        keyfold_buffer_free(outOrigin);
        return NULL;
    }
    (*env)->SetObjectArrayElement(env, result, 0, buffer_to_jstring_and_free(env, outRp));
    (*env)->SetObjectArrayElement(env, result, 1, buffer_to_jstring_and_free(env, outOrigin));
    return result;
}

JNIEXPORT jlongArray JNICALL
Java_app_keyfold_android_core_KeyfoldNative_completePasskeyTimes(
    JNIEnv *env, jclass clazz, jlong created, jlong lastUsed, jlong otherCreated, jlong otherUsed
) {
    (void)clazz;
    KeyfoldPasskeyTimes times = keyfold_complete_passkey_times(created, lastUsed, otherCreated, otherUsed);
    const jlong values[] = { times.created_at_ms, times.last_used_at_ms };
    jlongArray out = (*env)->NewLongArray(env, 2);
    if (out) (*env)->SetLongArrayRegion(env, out, 0, 2, values);
    return out;
}

JNIEXPORT jboolean JNICALL
Java_app_keyfold_android_core_KeyfoldNative_passkeyIsAutofillDomain(
    JNIEnv *env, jclass clazz, jbyteArray rpIdArr
) {
    (void)clazz;
    if (!rpIdArr) return JNI_FALSE;
    jsize len = (*env)->GetArrayLength(env, rpIdArr);
    jbyte *rp = (*env)->GetByteArrayElements(env, rpIdArr, NULL);
    if (!rp) return JNI_FALSE;
    bool allowed = keyfold_passkey_is_autofill_domain((const uint8_t *)rp, (size_t)len);
    (*env)->ReleaseByteArrayElements(env, rpIdArr, rp, JNI_ABORT);
    return allowed ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT jbyteArray JNICALL
Java_app_keyfold_android_core_KeyfoldNative_passkeyValidatePkcs8(
    JNIEnv *env,
    jclass clazz,
    jbyteArray derArr
) {
    (void)clazz;
    if (!derArr) { throw_crypto_error(env, KF_ERR_NULL_POINTER); return NULL; }
    jsize derLen = (*env)->GetArrayLength(env, derArr);
    jbyte *der = (*env)->GetByteArrayElements(env, derArr, NULL);

    KeyfoldBuffer outDer = {NULL, 0, 0};
    int32_t rc = keyfold_passkey_validate_pkcs8((const uint8_t *)der, (size_t)derLen, &outDer);
    (*env)->ReleaseByteArrayElements(env, derArr, der, JNI_ABORT);
    if (rc != KF_OK) { throw_crypto_error(env, rc); return NULL; }
    return buffer_to_jbytearray_and_free(env, outDer);
}

/* ---- Vault Migration & FIDO CXF v1 ---- */

JNIEXPORT jstring JNICALL
Java_app_keyfold_android_core_KeyfoldNative_detectPasswordFile(
    JNIEnv *env, jclass clazz, jbyteArray filename, jbyteArray input
) {
    (void)clazz;
    if (!filename || !input) { throw_crypto_error(env, KF_ERR_NULL_POINTER); return NULL; }
    jsize flen = (*env)->GetArrayLength(env, filename);
    jsize len = (*env)->GetArrayLength(env, input);
    jbyte *name = (*env)->GetByteArrayElements(env, filename, NULL);
    if (!name) return NULL;
    jbyte *data = (*env)->GetByteArrayElements(env, input, NULL);
    if (!data) {
        (*env)->ReleaseByteArrayElements(env, filename, name, JNI_ABORT);
        return NULL;
    }
    KeyfoldBuffer out = {NULL, 0, 0};
    int32_t rc = keyfold_detect_password_file(
        (const uint8_t *)name, (size_t)flen, (const uint8_t *)data, (size_t)len, &out);
    (*env)->ReleaseByteArrayElements(env, input, data, JNI_ABORT);
    (*env)->ReleaseByteArrayElements(env, filename, name, JNI_ABORT);
    if (rc != KF_OK) { throw_crypto_error(env, rc); return NULL; }
    return buffer_to_jstring_and_free(env, out);
}

JNIEXPORT jstring JNICALL
Java_app_keyfold_android_core_KeyfoldNative_migrationProvidersJson(JNIEnv *env, jclass clazz) {
    (void)clazz;
    KeyfoldBuffer out = {NULL, 0, 0};
    int32_t rc = keyfold_migration_providers_json(&out);
    if (rc != KF_OK) { throw_crypto_error(env, rc); return NULL; }
    return buffer_to_jstring_and_free(env, out);
}

JNIEXPORT jstring JNICALL
Java_app_keyfold_android_core_KeyfoldNative_migrationParse(
    JNIEnv *env,
    jclass clazz,
    jbyteArray providerArr,
    jbyteArray filenameArr,
    jbyteArray inputArr
) {
    (void)clazz;
    if (!providerArr || !filenameArr || !inputArr) {
        throw_crypto_error(env, KF_ERR_NULL_POINTER);
        return NULL;
    }
    jsize pLen = (*env)->GetArrayLength(env, providerArr);
    jsize fLen = (*env)->GetArrayLength(env, filenameArr);
    jsize iLen = (*env)->GetArrayLength(env, inputArr);
    jbyte *pBytes = (*env)->GetByteArrayElements(env, providerArr, NULL);
    jbyte *fBytes = (*env)->GetByteArrayElements(env, filenameArr, NULL);
    jbyte *iBytes = (*env)->GetByteArrayElements(env, inputArr, NULL);

    KeyfoldBuffer out = {NULL, 0, 0};
    int32_t rc = keyfold_migration_parse(
        (const uint8_t *)pBytes, (size_t)pLen,
        (const uint8_t *)fBytes, (size_t)fLen,
        (const uint8_t *)iBytes, (size_t)iLen,
        &out
    );
    (*env)->ReleaseByteArrayElements(env, providerArr, pBytes, JNI_ABORT);
    (*env)->ReleaseByteArrayElements(env, filenameArr, fBytes, JNI_ABORT);
    (*env)->ReleaseByteArrayElements(env, inputArr, iBytes, JNI_ABORT);
    if (rc != KF_OK) { throw_crypto_error(env, rc); return NULL; }
    return buffer_to_jstring_and_free(env, out);
}

JNIEXPORT jstring JNICALL
Java_app_keyfold_android_core_KeyfoldNative_migrationExportCxf(
    JNIEnv *env,
    jclass clazz,
    jbyteArray requestJsonArr
) {
    (void)clazz;
    if (!requestJsonArr) { throw_crypto_error(env, KF_ERR_NULL_POINTER); return NULL; }
    jsize len = (*env)->GetArrayLength(env, requestJsonArr);
    jbyte *bytes = (*env)->GetByteArrayElements(env, requestJsonArr, NULL);

    KeyfoldBuffer out = {NULL, 0, 0};
    int32_t rc = keyfold_migration_export_cxf((const uint8_t *)bytes, (size_t)len, &out);
    (*env)->ReleaseByteArrayElements(env, requestJsonArr, bytes, JNI_ABORT);
    if (rc != KF_OK) { throw_crypto_error(env, rc); return NULL; }
    return buffer_to_jstring_and_free(env, out);
}

/* ---- Migration commit (core merge engine) ----
 *
 * Every payload here is JSON carrying passwords and passkey private keys, and item titles or
 * notes may hold 4-byte UTF-8 (emoji). It crosses as raw UTF-8 bytes in both directions, so no
 * Java string holding the whole payload is created on the native side.
 */

JNIEXPORT jbyteArray JNICALL
Java_app_keyfold_android_core_KeyfoldNative_mergeBegin(
    JNIEnv *env,
    jclass clazz,
    jbyteArray requestJsonArr,
    jlongArray outHandleArr
) {
    (void)clazz;
    if (!requestJsonArr || !outHandleArr) { throw_crypto_error(env, KF_ERR_NULL_POINTER); return NULL; }
    if ((*env)->GetArrayLength(env, outHandleArr) < 1) {
        throw_crypto_error(env, KF_ERR_INVALID_LENGTH);
        return NULL;
    }
    jsize len = (*env)->GetArrayLength(env, requestJsonArr);
    jbyte *bytes = (*env)->GetByteArrayElements(env, requestJsonArr, NULL);
    if (bytes == NULL) { throw_crypto_error(env, KF_ERR_PRIMITIVE); return NULL; }

    KeyfoldMergeHandle *handle = NULL;
    KeyfoldBuffer out = {NULL, 0, 0};
    int32_t rc = keyfold_merge_begin((const uint8_t *)bytes, (size_t)len, &handle, &out);
    (*env)->ReleaseByteArrayElements(env, requestJsonArr, bytes, JNI_ABORT);
    if (rc != KF_OK || handle == NULL) {
        if (handle != NULL) keyfold_merge_free(handle);
        keyfold_buffer_free(out);
        throw_crypto_error(env, rc != KF_OK ? rc : KF_ERR_PRIMITIVE);
        return NULL;
    }
    /* Hand the handle over before anything else can fail, so the caller can always free it. */
    jlong raw = (jlong)(uintptr_t)handle;
    (*env)->SetLongArrayRegion(env, outHandleArr, 0, 1, &raw);
    return buffer_to_jbytearray_and_free(env, out);
}

JNIEXPORT jbyteArray JNICALL
Java_app_keyfold_android_core_KeyfoldNative_mergeStep(
    JNIEnv *env,
    jclass clazz,
    jlong handle,
    jbyteArray replyJsonArr
) {
    (void)clazz;
    if (handle == 0 || !replyJsonArr) { throw_crypto_error(env, KF_ERR_NULL_POINTER); return NULL; }
    jsize len = (*env)->GetArrayLength(env, replyJsonArr);
    jbyte *bytes = (*env)->GetByteArrayElements(env, replyJsonArr, NULL);
    if (bytes == NULL) { throw_crypto_error(env, KF_ERR_PRIMITIVE); return NULL; }

    KeyfoldBuffer out = {NULL, 0, 0};
    int32_t rc = keyfold_merge_step(
        (KeyfoldMergeHandle *)(uintptr_t)handle,
        (const uint8_t *)bytes, (size_t)len,
        &out
    );
    (*env)->ReleaseByteArrayElements(env, replyJsonArr, bytes, JNI_ABORT);
    if (rc != KF_OK) { keyfold_buffer_free(out); throw_crypto_error(env, rc); return NULL; }
    return buffer_to_jbytearray_and_free(env, out);
}

JNIEXPORT void JNICALL
Java_app_keyfold_android_core_KeyfoldNative_mergeFree(JNIEnv *env, jclass clazz, jlong handle) {
    (void)env; (void)clazz;
    if (handle != 0) {
        keyfold_merge_free((KeyfoldMergeHandle *)(uintptr_t)handle);
    }
}

JNIEXPORT jbyteArray JNICALL
Java_app_keyfold_android_core_KeyfoldNative_mergeDuplicateFlags(
    JNIEnv *env,
    jclass clazz,
    jbyteArray requestJsonArr
) {
    (void)clazz;
    if (!requestJsonArr) { throw_crypto_error(env, KF_ERR_NULL_POINTER); return NULL; }
    jsize len = (*env)->GetArrayLength(env, requestJsonArr);
    jbyte *bytes = (*env)->GetByteArrayElements(env, requestJsonArr, NULL);
    if (bytes == NULL) { throw_crypto_error(env, KF_ERR_PRIMITIVE); return NULL; }

    KeyfoldBuffer out = {NULL, 0, 0};
    int32_t rc = keyfold_merge_duplicate_flags((const uint8_t *)bytes, (size_t)len, &out);
    (*env)->ReleaseByteArrayElements(env, requestJsonArr, bytes, JNI_ABORT);
    if (rc != KF_OK) { keyfold_buffer_free(out); throw_crypto_error(env, rc); return NULL; }
    return buffer_to_jbytearray_and_free(env, out);
}

JNIEXPORT jstring JNICALL
Java_app_keyfold_android_core_KeyfoldNative_primaryProtectedUsernameFieldId(
    JNIEnv *env,
    jclass clazz
) {
    (void)clazz;
    const char *id = keyfold_primary_protected_username_field_id();
    if (!id) { throw_crypto_error(env, KF_ERR_PRIMITIVE); return NULL; }
    return (*env)->NewStringUTF(env, id);
}

JNIEXPORT jboolean JNICALL
Java_app_keyfold_android_core_KeyfoldNative_canSaveUnboundEndpoint(
    JNIEnv *env, jclass clazz, jboolean importWrite, jboolean sameKind, jboolean hadHost
) {
    (void)env;
    (void)clazz;
    return keyfold_can_save_unbound_endpoint(importWrite, sameKind, hadHost) ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT jboolean JNICALL
Java_app_keyfold_android_core_KeyfoldNative_fieldPreservesWhitespace(
    JNIEnv *env, jclass clazz, jbyteArray fieldId, jboolean secret
) {
    (void)clazz;
    if (!fieldId) return JNI_TRUE;
    jsize len = (*env)->GetArrayLength(env, fieldId);
    jbyte *bytes = (*env)->GetByteArrayElements(env, fieldId, NULL);
    if (!bytes) return JNI_TRUE;
    bool keep = keyfold_field_preserves_whitespace((const uint8_t *)bytes, (size_t)len, secret);
    (*env)->ReleaseByteArrayElements(env, fieldId, bytes, JNI_ABORT);
    return keep ? JNI_TRUE : JNI_FALSE;
}

/* For core calls that take bytes and answer with bytes. */
static jbyteArray call_with_bytes(
    JNIEnv *env, jbyteArray request,
    int32_t (*call)(const uint8_t *, size_t, KeyfoldBuffer *)
) {
    if (!request) { throw_crypto_error(env, KF_ERR_NULL_POINTER); return NULL; }
    jsize len = (*env)->GetArrayLength(env, request);
    jbyte *bytes = (*env)->GetByteArrayElements(env, request, NULL);
    if (!bytes) { throw_crypto_error(env, KF_ERR_PRIMITIVE); return NULL; }
    KeyfoldBuffer out = {NULL, 0, 0};
    int32_t rc = call((const uint8_t *)bytes, (size_t)len, &out);
    (*env)->ReleaseByteArrayElements(env, request, bytes, JNI_ABORT);
    if (rc != KF_OK) { keyfold_buffer_free(out); throw_crypto_error(env, rc); return NULL; }
    return buffer_to_jbytearray_and_free(env, out);
}

JNIEXPORT jbyteArray JNICALL
Java_app_keyfold_android_core_KeyfoldNative_resolveEndpointEdit(JNIEnv *env, jclass clazz, jbyteArray request) {
    (void)clazz;
    return call_with_bytes(env, request, keyfold_resolve_endpoint_edit);
}

JNIEXPORT jbyteArray JNICALL
Java_app_keyfold_android_core_KeyfoldNative_resolveSshConnection(JNIEnv *env, jclass clazz, jbyteArray request) {
    (void)clazz;
    return call_with_bytes(env, request, keyfold_resolve_ssh_connection);
}

JNIEXPORT jbyteArray JNICALL
Java_app_keyfold_android_core_KeyfoldNative_displayDevEndpoint(JNIEnv *env, jclass clazz, jbyteArray request) {
    (void)clazz;
    return call_with_bytes(env, request, keyfold_display_dev_endpoint);
}

/* Device unlock tickets contain no root key. For the enrollment and open
 * operations the result is sensitive, so always use the wiping buffer bridge. */
JNIEXPORT jint JNICALL
Java_app_keyfold_android_core_KeyfoldNative_quickInfo(JNIEnv *env, jclass cls, jbyteArray ticket, jlong now, jint field) {
    (void)cls;
    jsize len = (*env)->GetArrayLength(env, ticket);
    jbyte *t = len ? (*env)->GetByteArrayElements(env, ticket, NULL) : NULL;
    if (len && !t) return 0;
    int32_t result = keyfold_quick_info((const uint8_t *)t, len, now, field);
    if (t) (*env)->ReleaseByteArrayElements(env, ticket, t, JNI_ABORT);
    return result;
}

JNIEXPORT jbyteArray JNICALL
Java_app_keyfold_android_core_KeyfoldNative_quickAction(JNIEnv *env, jclass cls, jint action, jint mode,
        jint hours, jlong verified, jlong now, jbyteArray ticket, jbyteArray secret, jbyteArray envelope) {
    (void)cls;
    jsize tn = (*env)->GetArrayLength(env, ticket);
    jsize sn = (*env)->GetArrayLength(env, secret);
    jsize en = (*env)->GetArrayLength(env, envelope);
    jbyte *t = tn ? (*env)->GetByteArrayElements(env, ticket, NULL) : NULL;
    if (tn && !t) return NULL;
    jboolean copy = JNI_FALSE;
    jbyte *s = (*env)->GetByteArrayElements(env, secret, &copy);
    jbyte *e = s ? (*env)->GetByteArrayElements(env, envelope, NULL) : NULL;
    KeyfoldBuffer buf = {NULL, 0, 0};
    int32_t rc = e ? keyfold_quick_action(action, mode, hours, verified, now,
        (const uint8_t *)t, tn, (const uint8_t *)s, sn, (const uint8_t *)e, en, &buf) : KF_ERR_NULL_POINTER;
    if (e) (*env)->ReleaseByteArrayElements(env, envelope, e, JNI_ABORT);
    if (s && copy) memset(s, 0, sn);
    if (s) (*env)->ReleaseByteArrayElements(env, secret, s, JNI_ABORT);
    if (t) (*env)->ReleaseByteArrayElements(env, ticket, t, JNI_ABORT);
    if (!e) return NULL;
    if (rc != KF_OK) { throw_crypto_error(env, rc); return NULL; }
    return buffer_to_jbytearray_and_free(env, buf);
}

JNIEXPORT jboolean JNICALL
Java_app_keyfold_android_core_KeyfoldNative_headFirst(JNIEnv *env, jclass cls,
    jlong aTime, jbyteArray a, jlong bTime, jbyteArray b) {
    (void)cls;
    if (!a || !b || (*env)->GetArrayLength(env, a) != 32 || (*env)->GetArrayLength(env, b) != 32) {
        throw_crypto_error(env, KF_ERR_INVALID_LENGTH);
        return JNI_FALSE;
    }
    uint8_t left[32], right[32];
    (*env)->GetByteArrayRegion(env, a, 0, 32, (jbyte *)left);
    (*env)->GetByteArrayRegion(env, b, 0, 32, (jbyte *)right);
    return keyfold_head_first(aTime, left, bTime, right) == 1;
}

JNIEXPORT jbyteArray JNICALL
Java_app_keyfold_android_core_KeyfoldNative_conflictChoices(JNIEnv *env, jclass cls, jbyteArray versions) {
    (void)cls;
    return call_with_bytes(env, versions, keyfold_conflict_choices);
}

JNIEXPORT jint JNICALL
Java_app_keyfold_android_core_KeyfoldNative_inventoryPages(JNIEnv *env, jclass cls) {
    (void)env; (void)cls;
    return (jint)keyfold_inventory_pages();
}

JNIEXPORT jint JNICALL
Java_app_keyfold_android_core_KeyfoldNative_inventoryIds(JNIEnv *env, jclass cls) {
    (void)env; (void)cls;
    return (jint)keyfold_inventory_ids();
}

JNIEXPORT jlong JNICALL
Java_app_keyfold_android_core_KeyfoldNative_recordVersion(JNIEnv *env, jclass cls) {
    (void)env; (void)cls;
    return (jlong)keyfold_record_version();
}

JNIEXPORT jboolean JNICALL
Java_app_keyfold_android_core_KeyfoldNative_wrapMatchesSpace(JNIEnv *env, jclass cls,
    jbyteArray data, jbyteArray space) {
    (void)cls;
    if (!data || !space) return JNI_FALSE;
    jsize len = (*env)->GetArrayLength(env, data);
    jsize space_len = (*env)->GetArrayLength(env, space);
    jbyte *bytes = (*env)->GetByteArrayElements(env, data, NULL);
    if (!bytes) return JNI_FALSE;
    jbyte *name = (*env)->GetByteArrayElements(env, space, NULL);
    int32_t rc = 0;
    if (name) {
        rc = keyfold_wrap_matches_space((uint8_t *)bytes, (size_t)len, (uint8_t *)name, (size_t)space_len);
        (*env)->ReleaseByteArrayElements(env, space, name, JNI_ABORT);
    }
    (*env)->ReleaseByteArrayElements(env, data, bytes, JNI_ABORT);
    return rc == 1;
}

JNIEXPORT jbyteArray JNICALL
Java_app_keyfold_android_core_KeyfoldNative_batchManifest(JNIEnv *env, jclass cls, jbyteArray data, jboolean reading) {
    (void)cls;
    if (!data) { throw_crypto_error(env, KF_ERR_NULL_POINTER); return NULL; }
    jsize len = (*env)->GetArrayLength(env, data);
    jbyte *bytes = (*env)->GetByteArrayElements(env, data, NULL);
    if (!bytes) return NULL;
    KeyfoldBuffer out = {NULL, 0, 0};
    int32_t rc = keyfold_batch_manifest((uint8_t *)bytes, (size_t)len, reading ? 1 : 0, &out);
    (*env)->ReleaseByteArrayElements(env, data, bytes, JNI_ABORT);
    if (rc != KF_OK) { throw_crypto_error(env, rc); return NULL; }
    return buffer_to_jbytearray_and_free(env, out);
}

JNIEXPORT jbyteArray JNICALL
Java_app_keyfold_android_core_KeyfoldNative_graphHeads(JNIEnv *env, jclass cls, jbyteArray data) {
    (void)cls;
    if (!data) { throw_crypto_error(env, KF_ERR_NULL_POINTER); return NULL; }
    jsize len = (*env)->GetArrayLength(env, data);
    jbyte *bytes = (*env)->GetByteArrayElements(env, data, NULL);
    if (!bytes) return NULL;
    KeyfoldBuffer out = {NULL, 0, 0};
    int32_t rc = keyfold_graph_heads((uint8_t *)bytes, (size_t)len, &out);
    (*env)->ReleaseByteArrayElements(env, data, bytes, JNI_ABORT);
    if (rc != KF_OK) { throw_crypto_error(env, rc); return NULL; }
    return buffer_to_jbytearray_and_free(env, out);
}

JNIEXPORT jboolean JNICALL
Java_app_keyfold_android_core_KeyfoldNative_recordSupported(JNIEnv *env, jclass cls, jbyteArray data) {
    (void)cls;
    if (!data) return JNI_FALSE;
    jsize len = (*env)->GetArrayLength(env, data);
    jbyte *bytes = (*env)->GetByteArrayElements(env, data, NULL);
    if (!bytes) return JNI_FALSE;
    int32_t rc = keyfold_record_supported((uint8_t *)bytes, (size_t)len);
    (*env)->ReleaseByteArrayElements(env, data, bytes, JNI_ABORT);
    return rc == 1;
}

JNIEXPORT jbyteArray JNICALL
Java_app_keyfold_android_core_KeyfoldNative_wrapHistory(JNIEnv *env, jclass cls,
    jbyteArray history, jbyteArray current, jbyteArray next) {
    (void)cls;
    if (!history || !current || !next) { throw_crypto_error(env, KF_ERR_NULL_POINTER); return NULL; }
    jbyteArray inputs[] = {history, current, next};
    jbyte *bytes[3] = {NULL, NULL, NULL};
    size_t lengths[3] = {0, 0, 0};
    KeyfoldBuffer out = {NULL, 0, 0};
    int32_t rc = KF_ERR_NULL_POINTER;
    for (int i = 0; i < 3; i++) {
        lengths[i] = (size_t)(*env)->GetArrayLength(env, inputs[i]);
        if (lengths[i]) {
            bytes[i] = (*env)->GetByteArrayElements(env, inputs[i], NULL);
            if (!bytes[i]) goto release;
        }
    }
    rc = keyfold_wrap_history((uint8_t *)bytes[0], lengths[0], (uint8_t *)bytes[1], lengths[1],
        (uint8_t *)bytes[2], lengths[2], &out);
release:
    for (int i = 0; i < 3; i++) {
        if (bytes[i]) (*env)->ReleaseByteArrayElements(env, inputs[i], bytes[i], JNI_ABORT);
    }
    if ((*env)->ExceptionCheck(env)) return NULL;
    if (rc != KF_OK) { throw_crypto_error(env, rc); return NULL; }
    return buffer_to_jbytearray_and_free(env, out);
}

/* ---- One-File Backup (`.kfbackup`) ---- */

/* Code 1 carries the locale key of a user-facing error in the output buffer. */
static void throw_backup_error(JNIEnv *env, int32_t rc, KeyfoldBuffer buf) {
    if (rc != 1) {
        keyfold_buffer_free(buf);
        throw_crypto_error(env, rc);
        return;
    }
    jstring key = buffer_to_jstring_and_free(env, buf);
    if (key == NULL) return;
    jclass cls = (*env)->FindClass(env, "app/keyfold/android/core/VaultBackupException");
    jmethodID ctor = cls != NULL ? (*env)->GetMethodID(env, cls, "<init>", "(Ljava/lang/String;)V") : NULL;
    jobject ex = ctor != NULL ? (*env)->NewObject(env, cls, ctor, key) : NULL;
    if (ex != NULL) (*env)->Throw(env, (jthrowable)ex);
}

JNIEXPORT jbyteArray JNICALL
Java_app_keyfold_android_core_KeyfoldNative_backupBuild(JNIEnv *env, jclass cls,
    jbyteArray root, jbyteArray wrap, jlong createdMs, jbyteArray name, jbyteArray glyph, jbyteArray records) {
    (void)cls;
    jbyteArray inputs[] = {root, wrap, name, glyph, records};
    jbyte *bytes[5] = {NULL, NULL, NULL, NULL, NULL};
    size_t lengths[5] = {0, 0, 0, 0, 0};
    KeyfoldBuffer out = {NULL, 0, 0};
    int32_t rc = KF_ERR_NULL_POINTER;
    for (int i = 0; i < 5; i++) {
        if (inputs[i] == NULL) goto release;
        lengths[i] = (size_t)(*env)->GetArrayLength(env, inputs[i]);
        bytes[i] = (*env)->GetByteArrayElements(env, inputs[i], NULL);
        if (bytes[i] == NULL) goto release;
    }
    if (lengths[0] != 32) { rc = KF_ERR_INVALID_LENGTH; goto release; }
    rc = keyfold_backup_build((uint8_t *)bytes[0], (uint8_t *)bytes[1], lengths[1], createdMs,
        (uint8_t *)bytes[2], lengths[2], (uint8_t *)bytes[3], lengths[3],
        (uint8_t *)bytes[4], lengths[4], &out);
release:
    if (bytes[0] != NULL) memset(bytes[0], 0, lengths[0]);
    for (int i = 0; i < 5; i++) {
        if (bytes[i] != NULL) (*env)->ReleaseByteArrayElements(env, inputs[i], bytes[i], JNI_ABORT);
    }
    if ((*env)->ExceptionCheck(env)) { keyfold_buffer_free(out); return NULL; }
    if (rc != KF_OK) { throw_backup_error(env, rc, out); return NULL; }
    return buffer_to_jbytearray_and_free(env, out);
}

JNIEXPORT jbyteArray JNICALL
Java_app_keyfold_android_core_KeyfoldNative_backupWrap(JNIEnv *env, jclass cls, jbyteArray file) {
    (void)cls;
    if (file == NULL) { throw_crypto_error(env, KF_ERR_NULL_POINTER); return NULL; }
    jsize len = (*env)->GetArrayLength(env, file);
    jbyte *bytes = (*env)->GetByteArrayElements(env, file, NULL);
    if (bytes == NULL) return NULL;
    KeyfoldBuffer out = {NULL, 0, 0};
    int32_t rc = keyfold_backup_wrap((uint8_t *)bytes, (size_t)len, &out);
    (*env)->ReleaseByteArrayElements(env, file, bytes, JNI_ABORT);
    if (rc != KF_OK) { throw_backup_error(env, rc, out); return NULL; }
    return buffer_to_jbytearray_and_free(env, out);
}

/* Returns name, glyph and length-prefixed records. The creation time goes to `createdMs[0]`. */
JNIEXPORT jobjectArray JNICALL
Java_app_keyfold_android_core_KeyfoldNative_backupOpen(JNIEnv *env, jclass cls,
    jbyteArray file, jbyteArray root, jlongArray createdMs) {
    (void)cls;
    if (file == NULL || root == NULL || createdMs == NULL) { throw_crypto_error(env, KF_ERR_NULL_POINTER); return NULL; }
    if ((*env)->GetArrayLength(env, root) != 32) { throw_crypto_error(env, KF_ERR_INVALID_LENGTH); return NULL; }
    uint8_t key[32];
    (*env)->GetByteArrayRegion(env, root, 0, 32, (jbyte *)key);
    jsize len = (*env)->GetArrayLength(env, file);
    jbyte *bytes = (*env)->GetByteArrayElements(env, file, NULL);
    if (bytes == NULL) { memset(key, 0, sizeof(key)); return NULL; }
    int64_t created = 0;
    KeyfoldBuffer parts[3] = {{NULL, 0, 0}, {NULL, 0, 0}, {NULL, 0, 0}};
    int32_t rc = keyfold_backup_open((uint8_t *)bytes, (size_t)len, key, &created, &parts[0], &parts[1], &parts[2]);
    memset(key, 0, sizeof(key));
    (*env)->ReleaseByteArrayElements(env, file, bytes, JNI_ABORT);
    if (rc != KF_OK) {
        keyfold_buffer_free(parts[0]);
        keyfold_buffer_free(parts[1]);
        throw_backup_error(env, rc, parts[2]);
        return NULL;
    }
    jlong at = (jlong)created;
    (*env)->SetLongArrayRegion(env, createdMs, 0, 1, &at);
    jclass bytes_cls = (*env)->ExceptionCheck(env) ? NULL : (*env)->FindClass(env, "[B");
    jobjectArray out = bytes_cls != NULL ? (*env)->NewObjectArray(env, 3, bytes_cls, NULL) : NULL;
    for (int i = 0; i < 3; i++) {
        if (out == NULL || (*env)->ExceptionCheck(env)) { keyfold_buffer_free(parts[i]); continue; }
        jbyteArray part = buffer_to_jbytearray_and_free(env, parts[i]);
        if (part != NULL) {
            (*env)->SetObjectArrayElement(env, out, i, part);
            (*env)->DeleteLocalRef(env, part);
        }
    }
    return (*env)->ExceptionCheck(env) ? NULL : out;
}

JNIEXPORT jboolean JNICALL
Java_app_keyfold_android_core_KeyfoldNative_backupReminder(JNIEnv *env, jclass cls,
    jboolean hasRecords, jboolean otherCopy, jlong lastMs, jboolean changed, jlong nowMs) {
    (void)env; (void)cls;
    return keyfold_backup_reminder(hasRecords, otherCopy, lastMs, changed, nowMs) != 0;
}

JNIEXPORT jstring JNICALL
Java_app_keyfold_android_core_KeyfoldNative_backupFileName(JNIEnv *env, jclass cls, jbyteArray identity, jbyteArray date) {
    (void)cls;
    if (identity == NULL || date == NULL) { throw_crypto_error(env, KF_ERR_NULL_POINTER); return NULL; }
    jbyte *name = (*env)->GetByteArrayElements(env, identity, NULL);
    if (name == NULL) return NULL;
    jbyte *day = (*env)->GetByteArrayElements(env, date, NULL);
    if (day == NULL) { (*env)->ReleaseByteArrayElements(env, identity, name, JNI_ABORT); return NULL; }
    KeyfoldBuffer out = {NULL, 0, 0};
    int32_t rc = keyfold_backup_file_name((uint8_t *)name, (size_t)(*env)->GetArrayLength(env, identity),
        (uint8_t *)day, (size_t)(*env)->GetArrayLength(env, date), &out);
    (*env)->ReleaseByteArrayElements(env, date, day, JNI_ABORT);
    (*env)->ReleaseByteArrayElements(env, identity, name, JNI_ABORT);
    if (rc != KF_OK) { keyfold_buffer_free(out); throw_crypto_error(env, rc); return NULL; }
    return buffer_to_jstring_and_free(env, out);
}

JNIEXPORT jbyteArray JNICALL
Java_app_keyfold_android_core_KeyfoldNative_hubJoinRequest(JNIEnv *env, jclass cls, jbyteArray name, jbyteArray space) {
    (void)cls;
    if (name == NULL || space == NULL) { throw_crypto_error(env, KF_ERR_NULL_POINTER); return NULL; }
    jbyte *n = (*env)->GetByteArrayElements(env, name, NULL);
    if (n == NULL) return NULL;
    jbyte *s = (*env)->GetByteArrayElements(env, space, NULL);
    if (s == NULL) { (*env)->ReleaseByteArrayElements(env, name, n, JNI_ABORT); return NULL; }
    KeyfoldBuffer out = {NULL, 0, 0};
    int32_t rc = keyfold_hub_join_request((uint8_t *)n, (size_t)(*env)->GetArrayLength(env, name),
        (uint8_t *)s, (size_t)(*env)->GetArrayLength(env, space), &out);
    (*env)->ReleaseByteArrayElements(env, space, s, JNI_ABORT);
    (*env)->ReleaseByteArrayElements(env, name, n, JNI_ABORT);
    if (rc != KF_OK) { keyfold_buffer_free(out); throw_crypto_error(env, rc); return NULL; }
    return buffer_to_jbytearray_and_free(env, out);
}

/* Returns the token and the code on separate lines, or a single line with a locale key. */
JNIEXPORT jstring JNICALL
Java_app_keyfold_android_core_KeyfoldNative_hubJoinRequested(JNIEnv *env, jclass cls, jint status, jbyteArray body) {
    (void)cls;
    if (body == NULL) { throw_crypto_error(env, KF_ERR_NULL_POINTER); return NULL; }
    jbyte *bytes = (*env)->GetByteArrayElements(env, body, NULL);
    if (bytes == NULL) return NULL;
    KeyfoldBuffer out = {NULL, 0, 0};
    int32_t rc = keyfold_hub_join_requested(status, (uint8_t *)bytes, (size_t)(*env)->GetArrayLength(env, body), &out);
    (*env)->ReleaseByteArrayElements(env, body, bytes, JNI_ABORT);
    if (rc != KF_OK && rc != 1) { keyfold_buffer_free(out); throw_crypto_error(env, rc); return NULL; }
    return buffer_to_jstring_and_free(env, out);
}

JNIEXPORT jint JNICALL
Java_app_keyfold_android_core_KeyfoldNative_hubJoinAnswer(JNIEnv *env, jclass cls, jint status, jbyteArray body) {
    (void)cls;
    if (body == NULL) { throw_crypto_error(env, KF_ERR_NULL_POINTER); return 3; }
    jbyte *bytes = (*env)->GetByteArrayElements(env, body, NULL);
    if (bytes == NULL) return 3;
    int32_t answer = keyfold_hub_join_answer(status, (uint8_t *)bytes, (size_t)(*env)->GetArrayLength(env, body));
    (*env)->ReleaseByteArrayElements(env, body, bytes, JNI_ABORT);
    return answer;
}

/* ---- Updates ---- */

static jbyte *borrow(JNIEnv *env, jbyteArray array, size_t *len) {
    *len = array == NULL ? 0 : (size_t)(*env)->GetArrayLength(env, array);
    return array == NULL ? NULL : (*env)->GetByteArrayElements(env, array, NULL);
}

static void give_back(JNIEnv *env, jbyteArray array, jbyte *bytes) {
    if (bytes != NULL) (*env)->ReleaseByteArrayElements(env, array, bytes, JNI_ABORT);
}

/* The status and the text: a result for 0, a locale key for 1. */
static jobjectArray update_result(JNIEnv *env, int32_t rc, KeyfoldBuffer out) {
    if (rc != KF_OK && rc != 1) { keyfold_buffer_free(out); throw_crypto_error(env, rc); return NULL; }
    jstring text = buffer_to_jstring_and_free(env, out);
    if (text == NULL) return NULL;
    jclass string_cls = (*env)->FindClass(env, "java/lang/String");
    jobjectArray pair = string_cls != NULL ? (*env)->NewObjectArray(env, 2, string_cls, NULL) : NULL;
    if (pair != NULL) (*env)->SetObjectArrayElement(env, pair, rc == KF_OK ? 0 : 1, text);
    return pair;
}

JNIEXPORT jobjectArray JNICALL
Java_app_keyfold_android_core_KeyfoldNative_updateManifestUrl(JNIEnv *env, jclass cls, jbyteArray current) {
    (void)cls;
    size_t len = 0;
    jbyte *bytes = borrow(env, current, &len);
    if (bytes == NULL) { throw_crypto_error(env, KF_ERR_NULL_POINTER); return NULL; }
    KeyfoldBuffer out = {NULL, 0, 0};
    int32_t rc = keyfold_update_manifest_url((uint8_t *)bytes, len, &out);
    give_back(env, current, bytes);
    return update_result(env, rc, out);
}

JNIEXPORT jobjectArray JNICALL
Java_app_keyfold_android_core_KeyfoldNative_updateCheck(
    JNIEnv *env, jclass cls, jbyteArray current, jbyteArray target, jbyteArray manifest) {
    (void)cls;
    size_t current_len = 0, target_len = 0, manifest_len = 0;
    jbyte *c = borrow(env, current, &current_len);
    jbyte *t = borrow(env, target, &target_len);
    jbyte *m = borrow(env, manifest, &manifest_len);
    KeyfoldBuffer out = {NULL, 0, 0};
    int32_t rc = c == NULL || t == NULL || m == NULL ? KF_ERR_NULL_POINTER
        : keyfold_update_check((uint8_t *)c, current_len, (uint8_t *)t, target_len, (uint8_t *)m, manifest_len, &out);
    give_back(env, manifest, m);
    give_back(env, target, t);
    give_back(env, current, c);
    return update_result(env, rc, out);
}

JNIEXPORT jobjectArray JNICALL
Java_app_keyfold_android_core_KeyfoldNative_updateVerify(
    JNIEnv *env, jclass cls, jbyteArray path, jbyteArray sha256, jlong size) {
    (void)cls;
    size_t path_len = 0, sha256_len = 0;
    jbyte *p = borrow(env, path, &path_len);
    jbyte *h = borrow(env, sha256, &sha256_len);
    KeyfoldBuffer out = {NULL, 0, 0};
    int32_t rc = p == NULL || h == NULL || size < 0 ? KF_ERR_NULL_POINTER
        : keyfold_update_verify((uint8_t *)p, path_len, (uint8_t *)h, sha256_len, (uint64_t)size, &out);
    give_back(env, sha256, h);
    give_back(env, path, p);
    return update_result(env, rc, out);
}

JNIEXPORT jboolean JNICALL
Java_app_keyfold_android_core_KeyfoldNative_updateCheckDue(JNIEnv *env, jclass cls, jlong last_checked, jlong now) {
    (void)env;
    (void)cls;
    return last_checked < 0 || now < 0 || keyfold_update_check_due((uint64_t)last_checked, (uint64_t)now);
}
