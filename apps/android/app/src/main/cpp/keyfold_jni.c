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

static jstring buffer_to_jstring_and_free(JNIEnv *env, KeyfoldBuffer buf) {
    char *tmp = (char *)malloc(buf.len + 1);
    if (tmp == NULL) {
        keyfold_buffer_free(buf);
        throw_crypto_error(env, KF_ERR_PRIMITIVE);
        return NULL;
    }
    if (buf.ptr != NULL && buf.len > 0) {
        memcpy(tmp, buf.ptr, buf.len);
    }
    tmp[buf.len] = '\0';
    keyfold_buffer_free(buf);
    jstring str = (*env)->NewStringUTF(env, tmp);
    memset(tmp, 0, strlen(tmp));
    free(tmp);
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
