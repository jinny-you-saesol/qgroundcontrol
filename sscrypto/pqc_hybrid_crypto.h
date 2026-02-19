/*
 * PQC Hybrid Crypto C Library Header
 * Post-Quantum Cryptography with ML-KEM + X25519 ECDHE + AES-256-GCM
 * 
 * Pure C implementation for Python ctypes binding
 */

#ifndef PQC_HYBRID_CRYPTO_H
#define PQC_HYBRID_CRYPTO_H

#include <stdint.h>
#include <stddef.h>

/* Try to include AWS-LC/BoringSSL base.h to detect library type */
#if defined(__has_include)
    #if __has_include(<openssl/base.h>)
        #include <openssl/base.h>
    #endif
#endif

#include <openssl/evp.h>

/* Detect PQC (ML-KEM) availability */
#if defined(OPENSSL_IS_BORINGSSL) || defined(AWSLC_API_VERSION) || defined(OPENSSL_IS_AWSLC) || defined(HAVE_OQS_PROVIDER)
    #define HAVE_PQC_KEM 1
#else
    #define HAVE_PQC_KEM 0
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* Constants */
/* ML-KEM (Kyber768) NID - AWS-LC uses final NIST names, others use draft names */
#if defined(AWSLC_API_VERSION) || defined(OPENSSL_IS_AWSLC)
    #define PQC_KEM_NID NID_MLKEM768  /* AWS-LC: Final NIST ML-KEM standard */
#else
    #define PQC_KEM_NID NID_KYBER768_R3  /* BoringSSL/OQS: Kyber draft round 3 */
#endif
#define PQC_HYBRID_KEY_LEN 32
#define PQC_NONCE_LEN 12
#define PQC_TAG_LEN 16
#define PQC_KEM_PUBLIC_KEY_LEN 1184  /* Kyber768 public key size */
#define PQC_KEM_CIPHERTEXT_LEN 1088  /* Kyber768 ciphertext size */
#define PQC_ECDH_PUBLIC_KEY_LEN 32   /* X25519 public key size */

/* Crypto context structure */
struct pqc_crypto_ctx {
    EVP_PKEY* kem_keypair;
    EVP_PKEY* ecdh_keypair;
    int keypair_generated;
};

typedef struct pqc_crypto_ctx pqc_crypto_ctx_t;

/* Error codes */
#define PQC_SUCCESS 0
#define PQC_ERROR_MEMORY -1
#define PQC_ERROR_KEYGEN -2
#define PQC_ERROR_ENCAPSULATE -3
#define PQC_ERROR_DECAPSULATE -4
#define PQC_ERROR_ENCRYPT -5
#define PQC_ERROR_DECRYPT -6
#define PQC_ERROR_INVALID_PARAM -7
#define PQC_ERROR_NO_KEYPAIR -8

/*
 * Create a new PQC crypto context
 * Returns: Context handle or NULL on error
 */
pqc_crypto_ctx_t* pqc_crypto_new(void);

/*
 * Free PQC crypto context
 */
void pqc_crypto_free(pqc_crypto_ctx_t* ctx);

/*
 * Generate ML-KEM and X25519 key pairs (Server/Alice side)
 * 
 * Args:
 *   ctx: Crypto context
 *   kem_public_out: Output buffer for ML-KEM public key (must be >= PQC_KEM_PUBLIC_KEY_LEN)
 *   kem_public_len: Output length of KEM public key
 *   ecdh_public_out: Output buffer for X25519 public key (must be >= PQC_ECDH_PUBLIC_KEY_LEN)
 *   ecdh_public_len: Output length of ECDH public key
 * 
 * Returns: PQC_SUCCESS or error code
 */
int pqc_generate_keypair(
    pqc_crypto_ctx_t* ctx,
    uint8_t* kem_public_out,
    size_t* kem_public_len,
    uint8_t* ecdh_public_out,
    size_t* ecdh_public_len
);

/*
 * Encapsulate to peer's public keys (Client/Bob side)
 * 
 * Args:
 *   ctx: Crypto context
 *   peer_kem_public: Peer's ML-KEM public key
 *   peer_kem_public_len: Length of peer's KEM public key
 *   peer_ecdh_public: Peer's X25519 public key
 *   peer_ecdh_public_len: Length of peer's ECDH public key
 *   kem_ciphertext_out: Output buffer for KEM ciphertext (must be >= PQC_KEM_CIPHERTEXT_LEN)
 *   kem_ciphertext_len: Output length of KEM ciphertext
 *   ecdh_public_out: Output buffer for ephemeral ECDH public key (must be >= PQC_ECDH_PUBLIC_KEY_LEN)
 *   ecdh_public_len: Output length of ECDH public key
 *   hybrid_key_out: Output buffer for derived hybrid key (must be >= PQC_HYBRID_KEY_LEN)
 * 
 * Returns: PQC_SUCCESS or error code
 */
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
);

/*
 * Decapsulate from ciphertext and peer's ECDH key (Server/Alice side)
 * 
 * Args:
 *   ctx: Crypto context (must have generated keypair first)
 *   kem_ciphertext: KEM ciphertext from peer
 *   kem_ciphertext_len: Length of KEM ciphertext
 *   peer_ecdh_public: Peer's ephemeral X25519 public key
 *   peer_ecdh_public_len: Length of peer's ECDH public key
 *   hybrid_key_out: Output buffer for derived hybrid key (must be >= PQC_HYBRID_KEY_LEN)
 * 
 * Returns: PQC_SUCCESS or error code
 */
int pqc_decapsulate(
    pqc_crypto_ctx_t* ctx,
    const uint8_t* kem_ciphertext,
    size_t kem_ciphertext_len,
    const uint8_t* peer_ecdh_public,
    size_t peer_ecdh_public_len,
    uint8_t* hybrid_key_out
);

/*
 * Encrypt data using AES-256-GCM with hybrid key
 * 
 * Args:
 *   hybrid_key: 32-byte hybrid key from key exchange
 *   plaintext: Data to encrypt
 *   plaintext_len: Length of plaintext
 *   aad: Additional authenticated data (can be NULL)
 *   aad_len: Length of AAD
 *   nonce_out: Output buffer for nonce (must be >= PQC_NONCE_LEN)
 *   ciphertext_out: Output buffer for ciphertext+tag (must be >= plaintext_len + PQC_TAG_LEN)
 *   ciphertext_len: Output length of ciphertext+tag
 * 
 * Returns: PQC_SUCCESS or error code
 */
int pqc_encrypt(
    const uint8_t* hybrid_key,
    const uint8_t* plaintext,
    size_t plaintext_len,
    const uint8_t* aad,
    size_t aad_len,
    uint8_t* nonce_out,
    uint8_t* ciphertext_out,
    size_t* ciphertext_len
);

/*
 * Decrypt data using AES-256-GCM with hybrid key
 * 
 * Args:
 *   hybrid_key: 32-byte hybrid key from key exchange
 *   ciphertext: Encrypted data with authentication tag
 *   ciphertext_len: Length of ciphertext+tag
 *   aad: Additional authenticated data (can be NULL, must match encryption)
 *   aad_len: Length of AAD
 *   nonce: Nonce used for encryption
 *   plaintext_out: Output buffer for plaintext (must be >= ciphertext_len)
 *   plaintext_len: Output length of plaintext
 * 
 * Returns: PQC_SUCCESS or error code
 */
int pqc_decrypt(
    const uint8_t* hybrid_key,
    const uint8_t* ciphertext,
    size_t ciphertext_len,
    const uint8_t* aad,
    size_t aad_len,
    const uint8_t* nonce,
    uint8_t* plaintext_out,
    size_t* plaintext_len
);

/*
 * Get error message for error code
 */
const char* pqc_error_string(int error_code);

#ifdef __cplusplus
}
#endif

#endif /* PQC_HYBRID_CRYPTO_H */
