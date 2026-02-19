/*
 * PQC Hybrid Key Exchange + AES-GCM Encryption Example (aws-lc-fork)
 *
 * This single file is both the guide and the sample program. It performs:
 *   1) ML-KEM (Kyber) encapsulate/decapsulate
 *   2) ECDHE (X25519) shared secret derivation
 *   3) Hybrid key derivation via HKDF
 *   4) AES-256-GCM encryption/decryption using the hybrid key
 *
 * Step-by-step flow (Alice/Bob)
 *   A1. Alice generates KEM key pair and ECDHE key pair.
 *   A2. Alice sends KEM public key + ECDHE public key to Bob.
 *   B1. Bob encapsulates to Alice's KEM public key -> (ciphertext, kem_ss_bob).
 *   B2. Bob derives ECDHE secret with Alice's ECDHE public key -> ecdh_ss_bob.
 *   B3. Bob computes hybrid_key = HKDF(kem_ss_bob || ecdh_ss_bob).
 *   B4. Bob sends ciphertext + Bob ECDHE public key to Alice.
 *   A3. Alice decapsulates ciphertext -> kem_ss_alice.
 *   A4. Alice derives ECDHE secret with Bob ECDHE public key -> ecdh_ss_alice.
 *   A5. Alice computes hybrid_key = HKDF(kem_ss_alice || ecdh_ss_alice).
 *   A6. Alice and Bob confirm hybrid_key match.
 *   B5. Bob encrypts a message using AES-256-GCM with hybrid_key.
 *   A7. Alice decrypts and verifies the message.
 *
 * Note
 *   - This repo uses Kyber Round-3 NIDs (e.g., NID_KYBER768_R3) as the
 *     ML-KEM-equivalent implementation. Replace the NID if ML-KEM-specific
 *     identifiers are added later.
 */

#include <openssl/aead.h>
#include <openssl/evp.h>
#include <openssl/hkdf.h>
#include <openssl/mem.h>
#include <openssl/rand.h>

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void hexdump(const char *label, const uint8_t *data, size_t len) {
  size_t i;
  printf("%s (%zu bytes): ", label, len);
  for (i = 0; i < len; i++) {
    printf("%02x", data[i]);
  }
  printf("\n");
}

static EVP_PKEY *generate_kem_key(int kem_nid) {
  EVP_PKEY_CTX *ctx = NULL;
  EVP_PKEY *pkey = NULL;

  ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_KEM, NULL);
  if (!ctx ||
      !EVP_PKEY_CTX_kem_set_params(ctx, kem_nid) ||
      !EVP_PKEY_keygen_init(ctx) ||
      !EVP_PKEY_keygen(ctx, &pkey)) {
    EVP_PKEY_free(pkey);
    EVP_PKEY_CTX_free(ctx);
    return NULL;
  }

  EVP_PKEY_CTX_free(ctx);
  return pkey;
}

static int get_raw_public_key(EVP_PKEY *pkey, uint8_t **out, size_t *out_len) {
  if (!EVP_PKEY_get_raw_public_key(pkey, NULL, out_len)) {
    return 0;
  }
  *out = malloc(*out_len);
  if (!*out) {
    return 0;
  }
  if (!EVP_PKEY_get_raw_public_key(pkey, *out, out_len)) {
    free(*out);
    *out = NULL;
    *out_len = 0;
    return 0;
  }
  return 1;
}

static int kem_encapsulate(int kem_nid, const uint8_t *pub, size_t pub_len,
                           uint8_t **ct, size_t *ct_len,
                           uint8_t **ss, size_t *ss_len) {
  int ok = 0;
  EVP_PKEY *peer = NULL;
  EVP_PKEY_CTX *ctx = NULL;

  peer = EVP_PKEY_kem_new_raw_public_key(kem_nid, pub, pub_len);
  if (!peer) {
    goto out;
  }

  ctx = EVP_PKEY_CTX_new(peer, NULL);
  if (!ctx) {
    goto out;
  }

  if (!EVP_PKEY_encapsulate(ctx, NULL, ct_len, NULL, ss_len)) {
    goto out;
  }

  *ct = malloc(*ct_len);
  *ss = malloc(*ss_len);
  if (!*ct || !*ss) {
    goto out;
  }

  if (!EVP_PKEY_encapsulate(ctx, *ct, ct_len, *ss, ss_len)) {
    goto out;
  }

  ok = 1;

out:
  if (!ok) {
    free(*ct);
    free(*ss);
    *ct = NULL;
    *ss = NULL;
    *ct_len = 0;
    *ss_len = 0;
  }
  EVP_PKEY_CTX_free(ctx);
  EVP_PKEY_free(peer);
  return ok;
}

static int kem_decapsulate(EVP_PKEY *sk, const uint8_t *ct, size_t ct_len,
                           uint8_t **ss, size_t *ss_len) {
  int ok = 0;
  EVP_PKEY_CTX *ctx = NULL;

  ctx = EVP_PKEY_CTX_new(sk, NULL);
  if (!ctx) {
    goto out;
  }

  if (!EVP_PKEY_decapsulate(ctx, NULL, ss_len, ct, ct_len)) {
    goto out;
  }

  *ss = malloc(*ss_len);
  if (!*ss) {
    goto out;
  }

  if (!EVP_PKEY_decapsulate(ctx, *ss, ss_len, ct, ct_len)) {
    goto out;
  }

  ok = 1;

out:
  if (!ok) {
    free(*ss);
    *ss = NULL;
    *ss_len = 0;
  }
  EVP_PKEY_CTX_free(ctx);
  return ok;
}

static EVP_PKEY *generate_x25519_key(void) {
  EVP_PKEY_CTX *ctx = NULL;
  EVP_PKEY *pkey = NULL;

  ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, NULL);
  if (!ctx ||
      !EVP_PKEY_keygen_init(ctx) ||
      !EVP_PKEY_keygen(ctx, &pkey)) {
    EVP_PKEY_free(pkey);
    EVP_PKEY_CTX_free(ctx);
    return NULL;
  }

  EVP_PKEY_CTX_free(ctx);
  return pkey;
}

static int ecdhe_derive(EVP_PKEY *priv, EVP_PKEY *peer, uint8_t **ss,
                        size_t *ss_len) {
  int ok = 0;
  EVP_PKEY_CTX *ctx = NULL;

  ctx = EVP_PKEY_CTX_new(priv, NULL);
  if (!ctx || !EVP_PKEY_derive_init(ctx) ||
      !EVP_PKEY_derive_set_peer(ctx, peer) ||
      !EVP_PKEY_derive(ctx, NULL, ss_len)) {
    goto out;
  }

  *ss = malloc(*ss_len);
  if (!*ss) {
    goto out;
  }

  if (!EVP_PKEY_derive(ctx, *ss, ss_len)) {
    goto out;
  }

  ok = 1;

out:
  if (!ok) {
    free(*ss);
    *ss = NULL;
    *ss_len = 0;
  }
  EVP_PKEY_CTX_free(ctx);
  return ok;
}

static int aes_gcm_encrypt(const uint8_t *key, size_t key_len,
                           const uint8_t *plaintext, size_t plaintext_len,
                           const uint8_t *aad, size_t aad_len,
                           uint8_t **nonce, size_t *nonce_len,
                           uint8_t **ciphertext, size_t *ciphertext_len) {
  int ok = 0;
  EVP_AEAD_CTX ctx;

  *nonce_len = 12;
  *nonce = malloc(*nonce_len);
  if (!*nonce) {
    return 0;
  }
  if (!RAND_bytes(*nonce, *nonce_len)) {
    goto out;
  }

  if (!EVP_AEAD_CTX_init(&ctx, EVP_aead_aes_256_gcm(), key, key_len, 16, NULL)) {
    goto out;
  }

  *ciphertext = malloc(plaintext_len + EVP_AEAD_MAX_OVERHEAD);
  if (!*ciphertext) {
    EVP_AEAD_CTX_cleanup(&ctx);
    goto out;
  }

  if (!EVP_AEAD_CTX_seal(&ctx, *ciphertext, ciphertext_len,
                         plaintext_len + EVP_AEAD_MAX_OVERHEAD,
                         *nonce, *nonce_len,
                         plaintext, plaintext_len,
                         aad, aad_len)) {
    EVP_AEAD_CTX_cleanup(&ctx);
    goto out;
  }

  EVP_AEAD_CTX_cleanup(&ctx);
  ok = 1;

out:
  if (!ok) {
    free(*nonce);
    free(*ciphertext);
    *nonce = NULL;
    *ciphertext = NULL;
    *nonce_len = 0;
    *ciphertext_len = 0;
  }
  return ok;
}

static int aes_gcm_decrypt(const uint8_t *key, size_t key_len,
                           const uint8_t *ciphertext, size_t ciphertext_len,
                           const uint8_t *aad, size_t aad_len,
                           const uint8_t *nonce, size_t nonce_len,
                           uint8_t **plaintext, size_t *plaintext_len) {
  int ok = 0;
  EVP_AEAD_CTX ctx;

  if (!EVP_AEAD_CTX_init(&ctx, EVP_aead_aes_256_gcm(), key, key_len, 16, NULL)) {
    return 0;
  }

  *plaintext = malloc(ciphertext_len);
  if (!*plaintext) {
    EVP_AEAD_CTX_cleanup(&ctx);
    return 0;
  }

  if (!EVP_AEAD_CTX_open(&ctx, *plaintext, plaintext_len, ciphertext_len,
                         nonce, nonce_len,
                         ciphertext, ciphertext_len,
                         aad, aad_len)) {
    EVP_AEAD_CTX_cleanup(&ctx);
    goto out;
  }

  EVP_AEAD_CTX_cleanup(&ctx);
  ok = 1;

out:
  if (!ok) {
    free(*plaintext);
    *plaintext = NULL;
    *plaintext_len = 0;
  }
  return ok;
}

int main(void) {
  const int kem_nid = NID_KYBER768_R3;  // ML-KEM equivalent in this repo
  const uint8_t info[] = "PQC-HYBRID-MLKEM-ECDHE";
  const uint8_t aad[] = "example-header";
  const uint8_t message[] = "Hello from PQC hybrid + AES-GCM";

  int ret = 1;
  EVP_PKEY *alice_kem = NULL;
  EVP_PKEY *alice_ecdh = NULL;
  EVP_PKEY *bob_ecdh = NULL;
  EVP_PKEY *peer_ecdh = NULL;

  uint8_t *alice_kem_pub = NULL;
  size_t alice_kem_pub_len = 0;
  uint8_t *alice_ecdh_pub = NULL;
  size_t alice_ecdh_pub_len = 0;

  uint8_t *ct = NULL;
  size_t ct_len = 0;
  uint8_t *kem_ss_bob = NULL;
  size_t kem_ss_bob_len = 0;
  uint8_t *kem_ss_alice = NULL;
  size_t kem_ss_alice_len = 0;

  uint8_t *bob_ecdh_pub = NULL;
  size_t bob_ecdh_pub_len = 0;
  uint8_t *ecdh_ss_bob = NULL;
  size_t ecdh_ss_bob_len = 0;
  uint8_t *ecdh_ss_alice = NULL;
  size_t ecdh_ss_alice_len = 0;

  uint8_t *ikm = NULL;
  size_t ikm_len = 0;
  const size_t hybrid_key_len = 32;
  uint8_t *hybrid_key_alice = NULL;
  uint8_t *hybrid_key_bob = NULL;

  uint8_t *nonce = NULL;
  size_t nonce_len = 0;
  uint8_t *ciphertext = NULL;
  size_t ciphertext_len = 0;
  uint8_t *plaintext = NULL;
  size_t plaintext_len = 0;

  /* ================================
   * Key Exchange (PQC + ECDHE)
   * ================================ */

  alice_kem = generate_kem_key(kem_nid);
  alice_ecdh = generate_x25519_key();
  if (!alice_kem || !alice_ecdh) {
    fprintf(stderr, "key generation failed\n");
    goto cleanup;
  }

  hybrid_key_alice = malloc(hybrid_key_len);
  hybrid_key_bob = malloc(hybrid_key_len);
  if (!hybrid_key_alice || !hybrid_key_bob) {
    fprintf(stderr, "malloc failed\n");
    goto cleanup;
  }

  if (!get_raw_public_key(alice_kem, &alice_kem_pub, &alice_kem_pub_len) ||
      !get_raw_public_key(alice_ecdh, &alice_ecdh_pub, &alice_ecdh_pub_len)) {
    fprintf(stderr, "get_raw_public_key failed\n");
    goto cleanup;
  }

  if (!kem_encapsulate(kem_nid, alice_kem_pub, alice_kem_pub_len,
                       &ct, &ct_len, &kem_ss_bob, &kem_ss_bob_len)) {
    fprintf(stderr, "KEM encapsulate failed\n");
    goto cleanup;
  }

  bob_ecdh = generate_x25519_key();
  if (!bob_ecdh ||
      !get_raw_public_key(bob_ecdh, &bob_ecdh_pub, &bob_ecdh_pub_len)) {
    fprintf(stderr, "Bob ECDHE keygen failed\n");
    goto cleanup;
  }

  peer_ecdh = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, NULL,
                                          alice_ecdh_pub, alice_ecdh_pub_len);
  if (!peer_ecdh) {
    fprintf(stderr, "peer ECDHE key import failed\n");
    goto cleanup;
  }

  if (!ecdhe_derive(bob_ecdh, peer_ecdh, &ecdh_ss_bob, &ecdh_ss_bob_len)) {
    fprintf(stderr, "Bob ECDHE derive failed\n");
    goto cleanup;
  }

  if (!kem_decapsulate(alice_kem, ct, ct_len, &kem_ss_alice,
                       &kem_ss_alice_len)) {
    fprintf(stderr, "KEM decapsulate failed\n");
    goto cleanup;
  }

  EVP_PKEY_free(peer_ecdh);
  peer_ecdh = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, NULL,
                                          bob_ecdh_pub, bob_ecdh_pub_len);
  if (!peer_ecdh) {
    fprintf(stderr, "peer ECDHE key import failed\n");
    goto cleanup;
  }

  if (!ecdhe_derive(alice_ecdh, peer_ecdh, &ecdh_ss_alice, &ecdh_ss_alice_len)) {
    fprintf(stderr, "Alice ECDHE derive failed\n");
    goto cleanup;
  }

  ikm_len = kem_ss_bob_len + ecdh_ss_bob_len;
  ikm = malloc(ikm_len);
  if (!ikm) {
    fprintf(stderr, "malloc failed\n");
    goto cleanup;
  }
  memcpy(ikm, kem_ss_bob, kem_ss_bob_len);
  memcpy(ikm + kem_ss_bob_len, ecdh_ss_bob, ecdh_ss_bob_len);
  if (!HKDF(hybrid_key_bob, hybrid_key_len, EVP_sha256(),
            ikm, ikm_len, NULL, 0, info, sizeof(info) - 1)) {
    fprintf(stderr, "HKDF failed (Bob)\n");
    goto cleanup;
  }

  OPENSSL_cleanse(ikm, ikm_len);
  memcpy(ikm, kem_ss_alice, kem_ss_alice_len);
  memcpy(ikm + kem_ss_alice_len, ecdh_ss_alice, ecdh_ss_alice_len);
  if (!HKDF(hybrid_key_alice, hybrid_key_len, EVP_sha256(),
            ikm, ikm_len, NULL, 0, info, sizeof(info) - 1)) {
    fprintf(stderr, "HKDF failed (Alice)\n");
    goto cleanup;
  }

  if (memcmp(hybrid_key_alice, hybrid_key_bob, hybrid_key_len) != 0) {
    fprintf(stderr, "hybrid key mismatch\n");
    goto cleanup;
  }

  /* ================================
   * AES-GCM Encryption/Decryption
   * ================================ */

  if (!aes_gcm_encrypt(hybrid_key_bob, hybrid_key_len,
                       message, sizeof(message) - 1,
                       aad, sizeof(aad) - 1,
                       &nonce, &nonce_len,
                       &ciphertext, &ciphertext_len)) {
    fprintf(stderr, "AES-GCM encrypt failed\n");
    goto cleanup;
  }

  if (!aes_gcm_decrypt(hybrid_key_alice, hybrid_key_len,
                       ciphertext, ciphertext_len,
                       aad, sizeof(aad) - 1,
                       nonce, nonce_len,
                       &plaintext, &plaintext_len)) {
    fprintf(stderr, "AES-GCM decrypt failed\n");
    goto cleanup;
  }

  printf("hybrid key match\n");
  hexdump("Hybrid key", hybrid_key_bob, hybrid_key_len);
  hexdump("AES-GCM nonce", nonce, nonce_len);
  hexdump("AES-GCM ciphertext+tag", ciphertext, ciphertext_len);
  printf("decrypted: %.*s\n", (int)plaintext_len, plaintext);

  ret = 0;

cleanup:
  if (hybrid_key_alice) {
    OPENSSL_cleanse(hybrid_key_alice, hybrid_key_len);
  }
  if (hybrid_key_bob) {
    OPENSSL_cleanse(hybrid_key_bob, hybrid_key_len);
  }
  if (ikm) {
    OPENSSL_cleanse(ikm, ikm_len);
  }
  if (kem_ss_alice) {
    OPENSSL_cleanse(kem_ss_alice, kem_ss_alice_len);
  }
  if (kem_ss_bob) {
    OPENSSL_cleanse(kem_ss_bob, kem_ss_bob_len);
  }
  if (ecdh_ss_alice) {
    OPENSSL_cleanse(ecdh_ss_alice, ecdh_ss_alice_len);
  }
  if (ecdh_ss_bob) {
    OPENSSL_cleanse(ecdh_ss_bob, ecdh_ss_bob_len);
  }
  if (plaintext) {
    OPENSSL_cleanse(plaintext, plaintext_len);
  }

  free(ikm);
  free(alice_kem_pub);
  free(alice_ecdh_pub);
  free(bob_ecdh_pub);
  free(ct);
  free(kem_ss_alice);
  free(kem_ss_bob);
  free(ecdh_ss_alice);
  free(ecdh_ss_bob);
  free(hybrid_key_alice);
  free(hybrid_key_bob);
  free(nonce);
  free(ciphertext);
  free(plaintext);

  EVP_PKEY_free(peer_ecdh);
  EVP_PKEY_free(alice_kem);
  EVP_PKEY_free(alice_ecdh);
  EVP_PKEY_free(bob_ecdh);

  return ret;
}
