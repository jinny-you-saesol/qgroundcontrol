# AWS-LC PQC Hybrid Key Exchange + AES-GCM 예제

이 문서는 `examples/pqc_hybrid_kex_aes_gcm.c`의 내용을 요약한 가이드입니다. 한 파일에서 **PQC hybrid key exchange**와 **AES-256-GCM encryption/decryption**을 순차적으로 수행합니다. 주요 용어는 영어 표기를 그대로 사용합니다.

## 개요

이 예제는 아래 4단계를 수행합니다.

1. **ML-KEM (Kyber) encapsulate/decapsulate**
2. **ECDHE (X25519) shared secret derivation**
3. **Hybrid key derivation via HKDF**
4. **AES-256-GCM encryption/decryption**

> Note: 이 repo는 ML-KEM 대신 Kyber Round-3 NID(`NID_KYBER768_R3`)를 사용합니다. ML-KEM 전용 NID가 추가되면 교체하세요.

## Step-by-step flow (Alice/Bob)

A1. Alice generates KEM key pair and ECDHE key pair.
A2. Alice sends KEM public key + ECDHE public key to Bob.
B1. Bob encapsulates to Alice's KEM public key -> (ciphertext, `kem_ss_bob`).
B2. Bob derives ECDHE secret with Alice's ECDHE public key -> `ecdh_ss_bob`.
B3. Bob computes `hybrid_key = HKDF(kem_ss_bob || ecdh_ss_bob)`.
B4. Bob sends ciphertext + Bob ECDHE public key to Alice.
A3. Alice decapsulates ciphertext -> `kem_ss_alice`.
A4. Alice derives ECDHE secret with Bob ECDHE public key -> `ecdh_ss_alice`.
A5. Alice computes `hybrid_key = HKDF(kem_ss_alice || ecdh_ss_alice)`.
A6. Alice and Bob confirm hybrid_key match.
B5. Bob encrypts a message using AES-256-GCM with hybrid_key.
A7. Alice decrypts and verifies the message.

## Key Exchange 단계 (PQC + ECDHE)

- **KEM key generation**
  - `EVP_PKEY_CTX_new_id(EVP_PKEY_KEM, NULL)`
  - `EVP_PKEY_CTX_kem_set_params(ctx, NID_KYBER768_R3)`
  - `EVP_PKEY_keygen_init`, `EVP_PKEY_keygen`
- **KEM encapsulate/decapsulate**
  - `EVP_PKEY_kem_new_raw_public_key`
  - `EVP_PKEY_encapsulate`
  - `EVP_PKEY_decapsulate`
- **ECDHE (X25519)**
  - `EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, NULL)`
  - `EVP_PKEY_keygen_init`, `EVP_PKEY_keygen`
  - `EVP_PKEY_new_raw_public_key`
  - `EVP_PKEY_derive_init`, `EVP_PKEY_derive_set_peer`, `EVP_PKEY_derive`
- **Hybrid KDF**
  - `HKDF(out, out_len, EVP_sha256(), ikm, ikm_len, salt, salt_len, info, info_len)`

## AES-GCM 단계

- **Encrypt**
  - `EVP_AEAD_CTX_init(&ctx, EVP_aead_aes_256_gcm(), key, key_len, 16, NULL)`
  - `EVP_AEAD_CTX_seal(&ctx, out, &out_len, max_out, nonce, nonce_len, in, in_len, aad, aad_len)`
- **Decrypt**
  - `EVP_AEAD_CTX_open(&ctx, out, &out_len, max_out, nonce, nonce_len, in, in_len, aad, aad_len)`

AES-GCM은 12-byte nonce를 사용하며, `nonce reuse`는 금지입니다.

## 빌드 및 실행 예시 (macOS)

```sh
cmake -B build -S .
cmake --build build

./build/examples/pqc_hybrid_kex_aes_gcm
```

## 파일 위치

- 코드+가이드(단일 파일): `examples/pqc_hybrid_kex_aes_gcm.c`
- 빌드 타겟: `pqc_hybrid_kex_aes_gcm`
