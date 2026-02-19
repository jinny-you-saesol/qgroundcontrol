/*
 * PQC Hybrid Crypto C Library Implementation
 * Post-Quantum Cryptography with ML-KEM + X25519 ECDHE + AES-256-GCM
 * 
 * Supports both BoringSSL and standard OpenSSL
 */

#include "pqc_hybrid_crypto.h"

/* Try to detect AWS-LC/BoringSSL by including base.h if available */
#if defined(__has_include)
    #if __has_include(<openssl/base.h>)
        #include <openssl/base.h>
    #endif
#endif

#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/err.h>
#include <openssl/nid.h>  /* For NID_MLKEM768 / NID_KYBER768_R3 */

/* Only include provider.h if not using AWS-LC/BoringSSL */
#if !defined(OPENSSL_IS_BORINGSSL) && !defined(AWSLC_API_VERSION) && !defined(OPENSSL_IS_AWSLC)
    #include <openssl/provider.h>
#endif

#include <stdlib.h>
#include <string.h>

/* Debug: Print what crypto library we detected */
#if defined(OPENSSL_IS_BORINGSSL)
    #pragma message("Detected: BoringSSL")
#elif defined(AWSLC_API_VERSION)
    #pragma message("Detected: AWS-LC")
#elif defined(OPENSSL_IS_AWSLC)
    #pragma message("Detected: AWS-LC (via OPENSSL_IS_AWSLC)")
#else
    #pragma message("Detected: Standard OpenSSL")
#endif

/* Detect BoringSSL vs AWS-LC vs standard OpenSSL */
#if defined(OPENSSL_IS_BORINGSSL)
    /* BoringSSL detected - use AEAD API */
    #define USE_BORINGSSL_AEAD 1
    #include <openssl/aead.h>
    #include <openssl/hkdf.h>
    #include <openssl/mem.h>
#elif defined(AWSLC_API_VERSION) || defined(OPENSSL_IS_AWSLC)
    /* AWS-LC detected - compatible with BoringSSL API */
    #define USE_BORINGSSL_AEAD 1
    #define OPENSSL_IS_BORINGSSL 1  /* AWS-LC is BoringSSL-compatible */
    #include <openssl/aead.h>
    #include <openssl/hkdf.h>
    #include <openssl/mem.h>
#else
    /* Standard OpenSSL - use EVP API */
    #define USE_BORINGSSL_AEAD 0
    #include <openssl/kdf.h>
#endif

/* Check for PQC (ML-KEM) support */
#if defined(OPENSSL_IS_BORINGSSL) || defined(AWSLC_API_VERSION) || defined(OPENSSL_IS_AWSLC) || defined(HAVE_OQS_PROVIDER)
    /* PQC key exchange available */
    #define HAVE_PQC_KEM 1
#else
    /* PQC not available - key exchange functions will return errors */
    #define HAVE_PQC_KEM 0
    #warning "ML-KEM (Kyber) not available. PQC key exchange disabled. Install OQS provider or use pre-shared keys."
#endif

/* Context structure is now defined in header for key persistence support */

/* Global provider references for OQS (only for standard OpenSSL with OQS provider) */
#if !defined(OPENSSL_IS_BORINGSSL) && !defined(AWSLC_API_VERSION) && !defined(OPENSSL_IS_AWSLC)
    static OSSL_PROVIDER* g_oqs_provider = NULL;
    static OSSL_PROVIDER* g_default_provider = NULL;
    static int g_providers_loaded = 0;

    /* Load OQS provider explicitly */
    static void ensure_providers_loaded(void) {
        if (g_providers_loaded) {
            return;
        }
        
    #if HAVE_PQC_KEM
        /* Try to load OQS provider for standard OpenSSL */
        g_oqs_provider = OSSL_PROVIDER_load(NULL, "oqsprovider");
        g_default_provider = OSSL_PROVIDER_load(NULL, "default");
        
        if (g_oqs_provider && g_default_provider) {
            g_providers_loaded = 1;
        }
    #endif
    }

    /* Unload providers on cleanup */
    static void unload_providers(void) {
        if (g_oqs_provider) {
            OSSL_PROVIDER_unload(g_oqs_provider);
            g_oqs_provider = NULL;
        }
        if (g_default_provider) {
            OSSL_PROVIDER_unload(g_default_provider);
            g_default_provider = NULL;
        }
        g_providers_loaded = 0;
    }
#else
    /* AWS-LC/BoringSSL don't use providers - no-op functions */
    static void ensure_providers_loaded(void) { }
    static void unload_providers(void) { }
#endif

/* Helper function declarations */
static EVP_PKEY* generate_kem_key(void);
static EVP_PKEY* generate_x25519_key(void);
static int get_raw_public_key(EVP_PKEY* pkey, uint8_t* out, size_t* out_len);
static int kem_encapsulate_internal(
    const uint8_t* peer_public, size_t peer_public_len,
    uint8_t* ct_out, size_t* ct_len,
    uint8_t* ss_out, size_t* ss_len
);
static int kem_decapsulate_internal(
    EVP_PKEY* private_key,
    const uint8_t* ciphertext, size_t ciphertext_len,
    uint8_t* ss_out, size_t* ss_len
);
static int ecdhe_derive_internal(
    EVP_PKEY* private_key,
    const uint8_t* peer_public, size_t peer_public_len,
    uint8_t* ss_out, size_t* ss_len
);
static int derive_hybrid_key(
    const uint8_t* kem_ss, size_t kem_ss_len,
    const uint8_t* ecdh_ss, size_t ecdh_ss_len,
    uint8_t* hybrid_key_out
);

/* Public API Implementation */

pqc_crypto_ctx_t* pqc_crypto_new(void) {
    /* Ensure OQS provider is loaded */
    ensure_providers_loaded();
    
    pqc_crypto_ctx_t* ctx = malloc(sizeof(pqc_crypto_ctx_t));
    if (!ctx) {
        return NULL;
    }
    
    ctx->kem_keypair = NULL;
    ctx->ecdh_keypair = NULL;
    ctx->keypair_generated = 0;
    
    return ctx;
}

void pqc_crypto_free(pqc_crypto_ctx_t* ctx) {
    if (!ctx) return;
    
    if (ctx->kem_keypair) {
        EVP_PKEY_free(ctx->kem_keypair);
    }
    if (ctx->ecdh_keypair) {
        EVP_PKEY_free(ctx->ecdh_keypair);
    }
    
    free(ctx);
}

int pqc_generate_keypair(
    pqc_crypto_ctx_t* ctx,
    uint8_t* kem_public_out,
    size_t* kem_public_len,
    uint8_t* ecdh_public_out,
    size_t* ecdh_public_len
) {
#if !HAVE_PQC_KEM
    /* PQC key exchange not available */
    (void)ctx; (void)kem_public_out; (void)kem_public_len;
    (void)ecdh_public_out; (void)ecdh_public_len;
    return PQC_ERROR_KEYGEN; /* Return error - not supported */
#else
    if (!ctx || !kem_public_out || !kem_public_len || 
        !ecdh_public_out || !ecdh_public_len) {
        return PQC_ERROR_INVALID_PARAM;
    }
    
    /* Generate KEM keypair */
    ctx->kem_keypair = generate_kem_key();
    if (!ctx->kem_keypair) {
        return PQC_ERROR_KEYGEN;
    }
    
    /* Generate ECDH keypair */
    ctx->ecdh_keypair = generate_x25519_key();
    if (!ctx->ecdh_keypair) {
        EVP_PKEY_free(ctx->kem_keypair);
        ctx->kem_keypair = NULL;
        return PQC_ERROR_KEYGEN;
    }
    
    /* Extract public keys */
    if (!get_raw_public_key(ctx->kem_keypair, kem_public_out, kem_public_len)) {
        EVP_PKEY_free(ctx->kem_keypair);
        EVP_PKEY_free(ctx->ecdh_keypair);
        ctx->kem_keypair = NULL;
        ctx->ecdh_keypair = NULL;
        return PQC_ERROR_KEYGEN;
    }
    
    if (!get_raw_public_key(ctx->ecdh_keypair, ecdh_public_out, ecdh_public_len)) {
        EVP_PKEY_free(ctx->kem_keypair);
        EVP_PKEY_free(ctx->ecdh_keypair);
        ctx->kem_keypair = NULL;
        ctx->ecdh_keypair = NULL;
        return PQC_ERROR_KEYGEN;
    }
    
    ctx->keypair_generated = 1;
    return PQC_SUCCESS;
#endif
}

int pqc_encapsulate(
    pqc_crypto_ctx_t* ctx,
    const uint8_t* peer_kem_public,
    size_t peer_kem_public_len,
    const uint8_t* peer_ecdh_public,
    size_t peer_ecdh_public_len,
    uint8_t* kem_ciphertext_out,
    size_t* kem_ciphertext_len,
    uint8_t* ecdh_public_out,
    size_t* ecdh_public_len,
    uint8_t* hybrid_key_out
) {
#if !HAVE_PQC_KEM
    /* PQC key exchange not available */
    (void)ctx; (void)peer_kem_public; (void)peer_kem_public_len;
    (void)peer_ecdh_public; (void)peer_ecdh_public_len;
    (void)kem_ciphertext_out; (void)kem_ciphertext_len;
    (void)ecdh_public_out; (void)ecdh_public_len; (void)hybrid_key_out;
    return PQC_ERROR_ENCAPSULATE;
#else
    EVP_PKEY* ecdh_key = NULL;
    uint8_t kem_ss[256];  /* Large enough for KEM shared secret */
    uint8_t ecdh_ss[32];
    size_t kem_ss_len = sizeof(kem_ss);
    size_t ecdh_ss_len = sizeof(ecdh_ss);
    int ret = PQC_ERROR_ENCAPSULATE;
    
    if (!ctx || !peer_kem_public || !peer_ecdh_public || 
        !kem_ciphertext_out || !kem_ciphertext_len ||
        !ecdh_public_out || !ecdh_public_len || !hybrid_key_out) {
        return PQC_ERROR_INVALID_PARAM;
    }
    
    /* KEM encapsulation */
    if (!kem_encapsulate_internal(peer_kem_public, peer_kem_public_len,
                                   kem_ciphertext_out, kem_ciphertext_len,
                                   kem_ss, &kem_ss_len)) {
        goto cleanup;
    }
    
    /* Generate ephemeral ECDH key */
    ecdh_key = generate_x25519_key();
    if (!ecdh_key) {
        goto cleanup;
    }
    
    /* Get our ECDH public key */
    if (!get_raw_public_key(ecdh_key, ecdh_public_out, ecdh_public_len)) {
        goto cleanup;
    }
    
    /* ECDH derivation with peer's public key */
    if (!ecdhe_derive_internal(ecdh_key, peer_ecdh_public, peer_ecdh_public_len,
                                ecdh_ss, &ecdh_ss_len)) {
        goto cleanup;
    }
    
    /* Derive hybrid key */
    if (!derive_hybrid_key(kem_ss, kem_ss_len, ecdh_ss, ecdh_ss_len, hybrid_key_out)) {
        goto cleanup;
    }
    
    ret = PQC_SUCCESS;
    
cleanup:
    /* Clear sensitive data */
#if USE_BORINGSSL_AEAD
    OPENSSL_cleanse(kem_ss, sizeof(kem_ss));
    OPENSSL_cleanse(ecdh_ss, sizeof(ecdh_ss));
#else
    memset(kem_ss, 0, sizeof(kem_ss));
    memset(ecdh_ss, 0, sizeof(ecdh_ss));
#endif
    if (ecdh_key) {
        EVP_PKEY_free(ecdh_key);
    }
    
    return ret;
#endif /* HAVE_PQC_KEM */
}

int pqc_decapsulate(
    pqc_crypto_ctx_t* ctx,
    const uint8_t* kem_ciphertext,
    size_t kem_ciphertext_len,
    const uint8_t* peer_ecdh_public,
    size_t peer_ecdh_public_len,
    uint8_t* hybrid_key_out
) {
#if !HAVE_PQC_KEM
    /* PQC key exchange not available */
    (void)ctx; (void)kem_ciphertext; (void)kem_ciphertext_len;
    (void)peer_ecdh_public; (void)peer_ecdh_public_len; (void)hybrid_key_out;
    return PQC_ERROR_DECAPSULATE;
#else
    uint8_t kem_ss[256];
    uint8_t ecdh_ss[32];
    size_t kem_ss_len = sizeof(kem_ss);
    size_t ecdh_ss_len = sizeof(ecdh_ss);
    int ret = PQC_ERROR_DECAPSULATE;
    
    if (!ctx || !kem_ciphertext || !peer_ecdh_public || !hybrid_key_out) {
        return PQC_ERROR_INVALID_PARAM;
    }
    
    if (!ctx->keypair_generated) {
        return PQC_ERROR_NO_KEYPAIR;
    }
    
    /* KEM decapsulation */
    if (!kem_decapsulate_internal(ctx->kem_keypair, kem_ciphertext, kem_ciphertext_len,
                                   kem_ss, &kem_ss_len)) {
        goto cleanup;
    }
    
    /* ECDH derivation with peer's public key */
    if (!ecdhe_derive_internal(ctx->ecdh_keypair, peer_ecdh_public, peer_ecdh_public_len,
                                ecdh_ss, &ecdh_ss_len)) {
        goto cleanup;
    }
    
    /* Derive hybrid key */
    if (!derive_hybrid_key(kem_ss, kem_ss_len, ecdh_ss, ecdh_ss_len, hybrid_key_out)) {
        goto cleanup;
    }
    
    ret = PQC_SUCCESS;
    
cleanup:
    /* Clear sensitive data */
#if USE_BORINGSSL_AEAD
    OPENSSL_cleanse(kem_ss, sizeof(kem_ss));
    OPENSSL_cleanse(ecdh_ss, sizeof(ecdh_ss));
#else
    memset(kem_ss, 0, sizeof(kem_ss));
    memset(ecdh_ss, 0, sizeof(ecdh_ss));
#endif
    
    return ret;
#endif /* HAVE_PQC_KEM */
}

int pqc_encrypt(
    const uint8_t* hybrid_key,
    const uint8_t* plaintext,
    size_t plaintext_len,
    const uint8_t* aad,
    size_t aad_len,
    uint8_t* nonce_out,
    uint8_t* ciphertext_out,
    size_t* ciphertext_len
) {
    if (!hybrid_key || !plaintext || !nonce_out || !ciphertext_out || !ciphertext_len) {
        return PQC_ERROR_INVALID_PARAM;
    }
    
    /* Generate nonce */
    if (!RAND_bytes(nonce_out, PQC_NONCE_LEN)) {
        return PQC_ERROR_ENCRYPT;
    }
    
#if USE_BORINGSSL_AEAD
    /* BoringSSL AEAD API */
    EVP_AEAD_CTX ctx;
    
    if (!EVP_AEAD_CTX_init(&ctx, EVP_aead_aes_256_gcm(),
                           hybrid_key, PQC_HYBRID_KEY_LEN,
                           PQC_TAG_LEN, NULL)) {
        return PQC_ERROR_ENCRYPT;
    }
    
    if (!EVP_AEAD_CTX_seal(&ctx, ciphertext_out, ciphertext_len,
                           plaintext_len + EVP_AEAD_MAX_OVERHEAD,
                           nonce_out, PQC_NONCE_LEN,
                           plaintext, plaintext_len,
                           aad, aad_len)) {
        EVP_AEAD_CTX_cleanup(&ctx);
        return PQC_ERROR_ENCRYPT;
    }
    
    EVP_AEAD_CTX_cleanup(&ctx);
    return PQC_SUCCESS;
    
#else
    /* Standard OpenSSL EVP API */
    EVP_CIPHER_CTX* ctx = NULL;
    int len = 0;
    
    ctx = EVP_CIPHER_CTX_new();
    if (!ctx) {
        return PQC_ERROR_ENCRYPT;
    }
    
    if (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, hybrid_key, nonce_out) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return PQC_ERROR_ENCRYPT;
    }
    
    if (aad && aad_len > 0) {
        if (EVP_EncryptUpdate(ctx, NULL, &len, aad, aad_len) != 1) {
            EVP_CIPHER_CTX_free(ctx);
            return PQC_ERROR_ENCRYPT;
        }
    }
    
    if (EVP_EncryptUpdate(ctx, ciphertext_out, &len, plaintext, plaintext_len) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return PQC_ERROR_ENCRYPT;
    }
    *ciphertext_len = len;
    
    if (EVP_EncryptFinal_ex(ctx, ciphertext_out + len, &len) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return PQC_ERROR_ENCRYPT;
    }
    *ciphertext_len += len;
    
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, PQC_TAG_LEN, 
                            ciphertext_out + *ciphertext_len) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return PQC_ERROR_ENCRYPT;
    }
    *ciphertext_len += PQC_TAG_LEN;
    
    EVP_CIPHER_CTX_free(ctx);
    return PQC_SUCCESS;
#endif
}

int pqc_decrypt(
    const uint8_t* hybrid_key,
    const uint8_t* ciphertext,
    size_t ciphertext_len,
    const uint8_t* aad,
    size_t aad_len,
    const uint8_t* nonce,
    uint8_t* plaintext_out,
    size_t* plaintext_len
) {
    if (!hybrid_key || !ciphertext || !nonce || !plaintext_out || !plaintext_len) {
        return PQC_ERROR_INVALID_PARAM;
    }
    
    if (ciphertext_len < PQC_TAG_LEN) {
        return PQC_ERROR_DECRYPT;
    }
    
#if USE_BORINGSSL_AEAD
    /* BoringSSL AEAD API */
    EVP_AEAD_CTX ctx;
    
    if (!EVP_AEAD_CTX_init(&ctx, EVP_aead_aes_256_gcm(),
                           hybrid_key, PQC_HYBRID_KEY_LEN,
                           PQC_TAG_LEN, NULL)) {
        return PQC_ERROR_DECRYPT;
    }
    
    if (!EVP_AEAD_CTX_open(&ctx, plaintext_out, plaintext_len, ciphertext_len,
                           nonce, PQC_NONCE_LEN,
                           ciphertext, ciphertext_len,
                           aad, aad_len)) {
        EVP_AEAD_CTX_cleanup(&ctx);
        return PQC_ERROR_DECRYPT;
    }
    
    EVP_AEAD_CTX_cleanup(&ctx);
    return PQC_SUCCESS;
    
#else
    /* Standard OpenSSL EVP API */
    EVP_CIPHER_CTX* ctx = NULL;
    int len = 0;
    
    ctx = EVP_CIPHER_CTX_new();
    if (!ctx) {
        return PQC_ERROR_DECRYPT;
    }
    
    if (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, hybrid_key, nonce) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return PQC_ERROR_DECRYPT;
    }
    
    if (aad && aad_len > 0) {
        if (EVP_DecryptUpdate(ctx, NULL, &len, aad, aad_len) != 1) {
            EVP_CIPHER_CTX_free(ctx);
            return PQC_ERROR_DECRYPT;
        }
    }
    
    size_t ct_len_no_tag = ciphertext_len - PQC_TAG_LEN;
    if (EVP_DecryptUpdate(ctx, plaintext_out, &len, ciphertext, ct_len_no_tag) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return PQC_ERROR_DECRYPT;
    }
    *plaintext_len = len;
    
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, PQC_TAG_LEN,
                            (void*)(ciphertext + ct_len_no_tag)) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return PQC_ERROR_DECRYPT;
    }
    
    if (EVP_DecryptFinal_ex(ctx, plaintext_out + len, &len) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return PQC_ERROR_DECRYPT;
    }
    *plaintext_len += len;
    
    EVP_CIPHER_CTX_free(ctx);
    return PQC_SUCCESS;
#endif
}

const char* pqc_error_string(int error_code) {
    switch (error_code) {
        case PQC_SUCCESS: return "Success";
        case PQC_ERROR_MEMORY: return "Memory allocation failed";
        case PQC_ERROR_KEYGEN: return "Key generation failed";
        case PQC_ERROR_ENCAPSULATE: return "KEM encapsulation failed";
        case PQC_ERROR_DECAPSULATE: return "KEM decapsulation failed";
        case PQC_ERROR_ENCRYPT: return "Encryption failed";
        case PQC_ERROR_DECRYPT: return "Decryption failed";
        case PQC_ERROR_INVALID_PARAM: return "Invalid parameter";
        case PQC_ERROR_NO_KEYPAIR: return "Keypair not generated";
        default: return "Unknown error";
    }
}

/* Helper function implementations */

#if HAVE_PQC_KEM
static EVP_PKEY* generate_kem_key(void) {
    fprintf(stderr, "[PQC DEBUG] Attempting to generate KEM key...\n");
    
#if defined(OPENSSL_IS_BORINGSSL)
    fprintf(stderr, "[PQC DEBUG] BoringSSL/AWS-LC detected\n");
#else
    fprintf(stderr, "[PQC DEBUG] Standard OpenSSL detected\n");
#endif
    
#if HAVE_PQC_KEM
    fprintf(stderr, "[PQC DEBUG] HAVE_PQC_KEM is enabled\n");
#else
    fprintf(stderr, "[PQC DEBUG] HAVE_PQC_KEM is disabled\n");
    return NULL;
#endif
    
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_KEM, NULL);
    EVP_PKEY* pkey = NULL;
    
    if (!ctx) {
        fprintf(stderr, "[PQC DEBUG] Failed to create KEM context (EVP_PKEY_CTX_new_id failed)\n");
        ERR_print_errors_fp(stderr);
        return NULL;
    }
    
    fprintf(stderr, "[PQC DEBUG] KEM context created, setting params...\n");
    
    if (!EVP_PKEY_CTX_kem_set_params(ctx, PQC_KEM_NID)) {
        fprintf(stderr, "[PQC DEBUG] EVP_PKEY_CTX_kem_set_params failed\n");
        ERR_print_errors_fp(stderr);
        EVP_PKEY_CTX_free(ctx);
        return NULL;
    }
    
    fprintf(stderr, "[PQC DEBUG] Params set, initializing keygen...\n");
    
    if (!EVP_PKEY_keygen_init(ctx)) {
        fprintf(stderr, "[PQC DEBUG] EVP_PKEY_keygen_init failed\n");
        ERR_print_errors_fp(stderr);
        EVP_PKEY_CTX_free(ctx);
        return NULL;
    }
    
    fprintf(stderr, "[PQC DEBUG] Keygen init done, generating key...\n");
    
    if (!EVP_PKEY_keygen(ctx, &pkey)) {
        fprintf(stderr, "[PQC DEBUG] EVP_PKEY_keygen failed\n");
        ERR_print_errors_fp(stderr);
        EVP_PKEY_free(pkey);
        EVP_PKEY_CTX_free(ctx);
        return NULL;
    }
    
    fprintf(stderr, "[PQC DEBUG] KEM key generated successfully!\n");
    EVP_PKEY_CTX_free(ctx);
    return pkey;
}

static EVP_PKEY* generate_x25519_key(void) {
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, NULL);
    EVP_PKEY* pkey = NULL;
    
    if (!ctx) return NULL;
    
    if (!EVP_PKEY_keygen_init(ctx) ||
        !EVP_PKEY_keygen(ctx, &pkey)) {
        EVP_PKEY_free(pkey);
        EVP_PKEY_CTX_free(ctx);
        return NULL;
    }
    
    EVP_PKEY_CTX_free(ctx);
    return pkey;
}

static int get_raw_public_key(EVP_PKEY* pkey, uint8_t* out, size_t* out_len) {
    if (!EVP_PKEY_get_raw_public_key(pkey, NULL, out_len)) {
        return 0;
    }
    if (!EVP_PKEY_get_raw_public_key(pkey, out, out_len)) {
        return 0;
    }
    return 1;
}

static int kem_encapsulate_internal(
    const uint8_t* peer_public, size_t peer_public_len,
    uint8_t* ct_out, size_t* ct_len,
    uint8_t* ss_out, size_t* ss_len
) {
    EVP_PKEY* peer = NULL;
    EVP_PKEY_CTX* ctx = NULL;
    int ret = 0;
    
    peer = EVP_PKEY_kem_new_raw_public_key(PQC_KEM_NID, peer_public, peer_public_len);
    if (!peer) goto cleanup;
    
    ctx = EVP_PKEY_CTX_new(peer, NULL);
    if (!ctx) goto cleanup;
    
    /* Get sizes */
    if (!EVP_PKEY_encapsulate(ctx, NULL, ct_len, NULL, ss_len)) {
        goto cleanup;
    }
    
    /* Encapsulate */
    if (!EVP_PKEY_encapsulate(ctx, ct_out, ct_len, ss_out, ss_len)) {
        goto cleanup;
    }
    
    ret = 1;
    
cleanup:
    if (ctx) EVP_PKEY_CTX_free(ctx);
    if (peer) EVP_PKEY_free(peer);
    return ret;
}

static int kem_decapsulate_internal(
    EVP_PKEY* private_key,
    const uint8_t* ciphertext, size_t ciphertext_len,
    uint8_t* ss_out, size_t* ss_len
) {
    EVP_PKEY_CTX* ctx = NULL;
    int ret = 0;
    
    ctx = EVP_PKEY_CTX_new(private_key, NULL);
    if (!ctx) return 0;
    
    /* Get size */
    if (!EVP_PKEY_decapsulate(ctx, NULL, ss_len, ciphertext, ciphertext_len)) {
        goto cleanup;
    }
    
    /* Decapsulate */
    if (!EVP_PKEY_decapsulate(ctx, ss_out, ss_len, ciphertext, ciphertext_len)) {
        goto cleanup;
    }
    
    ret = 1;
    
cleanup:
    if (ctx) EVP_PKEY_CTX_free(ctx);
    return ret;
}

static int ecdhe_derive_internal(
    EVP_PKEY* private_key,
    const uint8_t* peer_public, size_t peer_public_len,
    uint8_t* ss_out, size_t* ss_len
) {
    EVP_PKEY* peer = NULL;
    EVP_PKEY_CTX* ctx = NULL;
    int ret = 0;
    
    peer = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, NULL, peer_public, peer_public_len);
    if (!peer) return 0;
    
    ctx = EVP_PKEY_CTX_new(private_key, NULL);
    if (!ctx) {
        EVP_PKEY_free(peer);
        return 0;
    }
    
    if (!EVP_PKEY_derive_init(ctx) ||
        !EVP_PKEY_derive_set_peer(ctx, peer) ||
        !EVP_PKEY_derive(ctx, NULL, ss_len)) {
        goto cleanup;
    }
    
    if (!EVP_PKEY_derive(ctx, ss_out, ss_len)) {
        goto cleanup;
    }
    
    ret = 1;
    
cleanup:
    if (ctx) EVP_PKEY_CTX_free(ctx);
    if (peer) EVP_PKEY_free(peer);
    return ret;
}

static int derive_hybrid_key(
    const uint8_t* kem_ss, size_t kem_ss_len,
    const uint8_t* ecdh_ss, size_t ecdh_ss_len,
    uint8_t* hybrid_key_out
) {
    uint8_t ikm[512];  /* Large enough for concatenated secrets */
    size_t ikm_len;
    const uint8_t info[] = "PQC-HYBRID-MLKEM-ECDHE";
    int ret;
    
    /* Concatenate KEM and ECDH shared secrets */
    ikm_len = kem_ss_len + ecdh_ss_len;
    if (ikm_len > sizeof(ikm)) {
        return 0;
    }
    
    memcpy(ikm, kem_ss, kem_ss_len);
    memcpy(ikm + kem_ss_len, ecdh_ss, ecdh_ss_len);
    
#if USE_BORINGSSL_AEAD
    /* BoringSSL HKDF API */
    ret = HKDF(hybrid_key_out, PQC_HYBRID_KEY_LEN,
               EVP_sha256(),
               ikm, ikm_len,
               NULL, 0,  /* no salt */
               info, sizeof(info) - 1);
    
    OPENSSL_cleanse(ikm, sizeof(ikm));
    return ret;
    
#else
    /* Standard OpenSSL HKDF using EVP_PKEY_CTX */
    EVP_PKEY_CTX* pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, NULL);
    if (!pctx) {
        memset(ikm, 0, sizeof(ikm));
        return 0;
    }
    
    size_t outlen = PQC_HYBRID_KEY_LEN;
    ret = 0;
    
    if (EVP_PKEY_derive_init(pctx) == 1 &&
        EVP_PKEY_CTX_set_hkdf_md(pctx, EVP_sha256()) == 1 &&
        EVP_PKEY_CTX_set1_hkdf_key(pctx, ikm, ikm_len) == 1 &&
        EVP_PKEY_CTX_add1_hkdf_info(pctx, info, sizeof(info) - 1) == 1 &&
        EVP_PKEY_derive(pctx, hybrid_key_out, &outlen) == 1) {
        ret = 1;
    }
    
    EVP_PKEY_CTX_free(pctx);
    memset(ikm, 0, sizeof(ikm));
    return ret;
#endif
}

#endif /* HAVE_PQC_KEM - End of PQC key exchange helper functions */
