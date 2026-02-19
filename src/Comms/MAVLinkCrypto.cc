/****************************************************************************
 *
 * (c) 2009-2024 QGROUNDCONTROL PROJECT <http://www.qgroundcontrol.org>
 *
 * QGroundControl is licensed according to the terms in the file
 * COPYING.md in the root of the source code directory.
 *
 ****************************************************************************/

 #include "MAVLinkCrypto.h"
 #include "LinkInterface.h"
 #include "QGCLoggingCategory.h"
 
 #include <QtCore/QDataStream>
 #include <QtCore/QFile>
 #include <QtCore/QDir>
 #include <QtCore/QStandardPaths>
 #include <QtCore/QSettings>
 #include <QtEndian>
 #include <cstring>
 
 #ifdef QGC_OPENSSL_AVAILABLE
 #include <openssl/evp.h>
 #include <openssl/err.h>
 #include <openssl/rand.h>
 #else
 // Need EVP_PKEY definition even without QGC_OPENSSL_AVAILABLE for PQC
 #include <openssl/evp.h>
 #endif
 
 extern "C" {
 #include "pqc_hybrid_crypto.h"
 }
 
 QGC_LOGGING_CATEGORY(MAVLinkCryptoLog, "Comms.MAVLinkCrypto")
 
 bool MAVLinkCrypto::_opensslInitialized = false;
 
 MAVLinkCrypto::MAVLinkCrypto(QObject *parent)
     : QObject(parent)
 {
     qCDebug(MAVLinkCryptoLog) << "MAVLinkCrypto created with PQC Hybrid support";
     initOpenSSL();
     
     // Initialize PQC context
     _pqcContext = pqc_crypto_new();
     if (!_pqcContext) {
         qCWarning(MAVLinkCryptoLog) << "Failed to create PQC context";
     }
 }
 
 MAVLinkCrypto::~MAVLinkCrypto()
 {
     qCDebug(MAVLinkCryptoLog) << "MAVLinkCrypto destroyed";
     
     // Clear all session keys
     for (auto it = _linkSessionKeys.begin(); it != _linkSessionKeys.end(); ++it) {
         it.value().fill(0);  // Clear sensitive data
     }
     _linkSessionKeys.clear();
     _linkHasSessionKey.clear();
     
     // Free PQC context
     if (_pqcContext) {
         pqc_crypto_free(_pqcContext);
         _pqcContext = nullptr;
     }
 }
 
 void MAVLinkCrypto::initOpenSSL()
 {
     if (_opensslInitialized) {
         return;
     }
 
 #ifdef QGC_OPENSSL_AVAILABLE
     // Initialize OpenSSL (for older versions)
     // Modern OpenSSL versions auto-initialize
     OpenSSL_add_all_algorithms();
     ERR_load_crypto_strings();
 
     _opensslInitialized = true;
     qCDebug(MAVLinkCryptoLog) << "OpenSSL initialized";
 #else
     qCWarning(MAVLinkCryptoLog) << "OpenSSL not available - encryption disabled";
     _opensslInitialized = false;
 #endif
 }
 
 bool MAVLinkCrypto::setKeyFromHex(const QString &keyHex)
 {
     // Remove any spaces or separators
     QString cleanHex = keyHex;
     cleanHex.remove(QChar(' '));
     cleanHex.remove(QChar(':'));
     cleanHex.remove(QChar('-'));
 
     // Check length (64 hex chars = 32 bytes)
     if (cleanHex.length() != 64) {
         qCWarning(MAVLinkCryptoLog) << "Invalid key length:" << cleanHex.length() << "(expected 64 hex chars)";
         return false;
     }
 
     // Convert hex string to bytes
     QByteArray key = QByteArray::fromHex(cleanHex.toLatin1());
     return setKey(key);
 }
 
 bool MAVLinkCrypto::setKey(const QByteArray &key)
 {
     if (key.size() != 32) {
         qCWarning(MAVLinkCryptoLog) << "Invalid key size:" << key.size() << "(expected 32 bytes)";
         return false;
     }
 
     _key = key;
     qCDebug(MAVLinkCryptoLog) << "Encryption key set successfully";
     return true;
 }
 
 QString MAVLinkCrypto::getKeyHex() const
 {
     return QString::fromLatin1(_key.toHex());
 }
 
 bool MAVLinkCrypto::hasValidKey() const
 {
     return _key.size() == 32;
 }
 
 bool MAVLinkCrypto::isEncryptedPacket(const QByteArray &data)
 {
     // Minimum size check
     if (data.size() < ENCRYPTED_MIN_SIZE) {
         qCDebug(MAVLinkCryptoLog) << "  isEncrypted: size" << data.size() << "< min" << ENCRYPTED_MIN_SIZE << "→ NO";
         return false;
     }
 
     // Check if first byte is MAVLink magic byte
     const uint8_t firstByte = static_cast<uint8_t>(data[0]);
     if (firstByte == 0xFE || firstByte == 0xFD) {
         qCDebug(MAVLinkCryptoLog) << "  isEncrypted: firstByte=0x" << QString::number(firstByte, 16) << "(MAVLink magic) → NO";
         return false;  // Standard MAVLink packet (v1 or v2)
     }
 
     // Extract length field (big-endian)
     const uint8_t *dataPtr = reinterpret_cast<const uint8_t*>(data.constData());
     const uint32_t length = qFromBigEndian<uint32_t>(dataPtr);
 
     qCDebug(MAVLinkCryptoLog) << "  isEncrypted: firstByte=0x" << QString::number(firstByte, 16) 
                                << "length field=" << length << "packet size=" << data.size();
 
     // Validate length field
     // Expected: length + 4 (length field itself) = total packet size
     if (length + LENGTH_FIELD_SIZE == static_cast<uint32_t>(data.size())) {
         // Additional check: length should be >= minimum encrypted payload
         if (length >= NONCE_SIZE + TAG_SIZE) {
             qCDebug(MAVLinkCryptoLog) << "  isEncrypted: length valid → YES, ENCRYPTED!";
             return true;  // Likely encrypted packet
         }
     }
 
     qCDebug(MAVLinkCryptoLog) << "  isEncrypted: length mismatch (expected" << (length + LENGTH_FIELD_SIZE) << ") → NO";
     return false;
 }
 
 QByteArray MAVLinkCrypto::decryptIfEncrypted(const QByteArray &data, LinkInterface *link, bool *isEncrypted)
 {
     if (data.isEmpty()) {
         if (isEncrypted) {
             *isEncrypted = false;
         }
         return data;
     }
 
     _stats.totalPackets++;
     _stats.totalBytesReceived += data.size();
 
     // Log incoming packet for debugging
     const uint8_t firstByte = data.isEmpty() ? 0 : static_cast<uint8_t>(data[0]);
     qCDebug(MAVLinkCryptoLog) << "📥 Received packet:" << data.size() << "bytes, firstByte=0x" << QString::number(firstByte, 16) << "link=" << (void*)link;
 
     // Check if this looks like an encrypted packet
     if (!isEncryptedPacket(data)) {
         _stats.plainPackets++;
         _lastPacketWasEncrypted = false;
         if (isEncrypted) {
             *isEncrypted = false;
         }
         setLinkEncrypted(link, false);
         emit packetProcessed(false);
         qCDebug(MAVLinkCryptoLog) << "  → Plain MAVLink packet (magic=0x" << QString::number(firstByte, 16) << ")";
         return data;  // Return as-is (plain MAVLink)
     }
 
     // It's encrypted - attempt to decrypt
     _stats.encryptedPackets++;
     _lastPacketWasEncrypted = true;
     if (isEncrypted) {
         *isEncrypted = true;
     }
     setLinkEncrypted(link, true);  // Track per-link status
     
     //qCInfo(MAVLinkCryptoLog) << "🔐 ENCRYPTED packet detected!" << data.size() << "bytes";
 
 #ifndef QGC_OPENSSL_AVAILABLE
     static bool warnedOnce = false;
     if (!warnedOnce) {
         qCWarning(MAVLinkCryptoLog) << "Encrypted packet detected but OpenSSL not available";
         qCWarning(MAVLinkCryptoLog) << "QGroundControl was built without OpenSSL support";
         emit decryptionError("Encrypted packet detected but OpenSSL not available. Rebuild with OpenSSL support.");
         warnedOnce = true;
     }
     _stats.decryptionFailures++;
     return QByteArray();  // Return empty to drop packet
 #else
 
     if (!hasValidKey()) {
         qCWarning(MAVLinkCryptoLog) << "Encrypted packet detected but no decryption key set";
         _stats.decryptionFailures++;
         emit decryptionError("Encrypted packet detected but no decryption key set");
         return QByteArray();  // Return empty to drop packet
     }
 
     qCDebug(MAVLinkCryptoLog) << "  Attempting decryption with key...";
     QByteArray decrypted = decrypt(data, link);
     
     if (decrypted.isEmpty()) {
         _stats.decryptionFailures++;
         qCWarning(MAVLinkCryptoLog) << "❌ Decryption FAILED for packet of size" << data.size();
         qCWarning(MAVLinkCryptoLog) << "  First 32 bytes:" << data.left(32).toHex();
         emit decryptionError(QString("Decryption failed for packet of size %1").arg(data.size()));
     } else {
         _stats.decryptionSuccesses++;
         _stats.totalBytesDecrypted += decrypted.size();
         const uint8_t decryptedMagic = decrypted.isEmpty() ? 0 : static_cast<uint8_t>(decrypted[0]);
         //qCInfo(MAVLinkCryptoLog) << "✅ Decryption SUCCESS:" << data.size() << "→" << decrypted.size() << "bytes, magic=0x" << QString::number(decryptedMagic, 16);
         emit packetProcessed(true);  // Signal that an encrypted packet was successfully processed
         qCDebug(MAVLinkCryptoLog) << "Successfully decrypted packet:" 
                                    << data.size() << "bytes ->" << decrypted.size() << "bytes";
     }
 
     // Emit statistics update every 100 packets
     if (_stats.totalPackets % 100 == 0) {
         emit statisticsUpdated(_stats.totalPackets, _stats.encryptedPackets, _stats.decryptionFailures);
         //qCInfo(MAVLinkCryptoLog) << "Stats: total=" << _stats.totalPackets
         //                          << "encrypted=" << _stats.encryptedPackets
         //                          << "failures=" << _stats.decryptionFailures;
     }
 
     return decrypted;
 #endif
 }
 
 QByteArray MAVLinkCrypto::decrypt(const QByteArray &encryptedPacket, LinkInterface *linkInterface)
 {
 #ifndef QGC_OPENSSL_AVAILABLE
     Q_UNUSED(encryptedPacket);
     Q_UNUSED(linkInterface);
     qCWarning(MAVLinkCryptoLog) << "OpenSSL not available - cannot decrypt";
     return QByteArray();
 #else
     if (encryptedPacket.size() < ENCRYPTED_MIN_SIZE) {
         qCWarning(MAVLinkCryptoLog) << "Packet too small for encrypted format:" << encryptedPacket.size();
         return QByteArray();
     }
 
     // Choose decryption key: Per-link PQC session key if available, otherwise legacy key
     const uint8_t* decryptionKey = nullptr;
     bool usePQC = false;
     
     if (linkInterface && _linkHasSessionKey.value(linkInterface, false) && _linkSessionKeys.contains(linkInterface)) {
         // Use per-link PQC session key
         decryptionKey = reinterpret_cast<const uint8_t*>(_linkSessionKeys[linkInterface].constData());
         usePQC = true;
         qCDebug(MAVLinkCryptoLog) << "Using PQC session key for decryption on link";
     } else if (hasValidKey()) {
         // Fallback to legacy pre-shared key
         decryptionKey = reinterpret_cast<const uint8_t*>(_key.constData());
         qCDebug(MAVLinkCryptoLog) << "Using legacy key for decryption";
     } else {
         qCWarning(MAVLinkCryptoLog) << "No decryption key available";
         return QByteArray();
     }
 
     const uint8_t *data = reinterpret_cast<const uint8_t*>(encryptedPacket.constData());
     
     // Parse packet structure: [4-byte length][12-byte nonce][ciphertext][16-byte tag]
     
     // Extract length (big-endian)
     const uint32_t length = qFromBigEndian<uint32_t>(data);
     
     // Validate total packet size
     if (length + LENGTH_FIELD_SIZE != static_cast<uint32_t>(encryptedPacket.size())) {
         qCWarning(MAVLinkCryptoLog) << "Packet size mismatch: length field=" << length 
                                      << "actual=" << encryptedPacket.size();
         return QByteArray();
     }
     
     // Calculate ciphertext length
     const int ciphertextLength = length - NONCE_SIZE - TAG_SIZE;
     if (ciphertextLength < 0) {
         qCWarning(MAVLinkCryptoLog) << "Invalid ciphertext length:" << ciphertextLength;
         return QByteArray();
     }
     
     // Extract components
     const uint8_t *nonce = data + LENGTH_FIELD_SIZE;
     const uint8_t *ciphertext = nonce + NONCE_SIZE;
     const uint8_t *tag = ciphertext + ciphertextLength;
     
     // Prepare output buffer
     QByteArray plaintext;
     plaintext.resize(ciphertextLength);
     
     // Decrypt using OpenSSL EVP interface
     EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
     if (!ctx) {
         qCCritical(MAVLinkCryptoLog) << "Failed to create EVP context";
         return QByteArray();
     }
     
     int ret = 0;
     int len = 0;
     
     do {
         // Initialize decryption with AES-256-GCM
         ret = EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr,
                                   decryptionKey,
                                   nonce);
         if (ret != 1) {
             qCCritical(MAVLinkCryptoLog) << "EVP_DecryptInit_ex failed";
             break;
         }
         
         // Decrypt the ciphertext
         ret = EVP_DecryptUpdate(ctx,
                                 reinterpret_cast<uint8_t*>(plaintext.data()),
                                 &len,
                                 ciphertext,
                                 ciphertextLength);
         if (ret != 1) {
             qCCritical(MAVLinkCryptoLog) << "EVP_DecryptUpdate failed";
             break;
         }
         
         int plaintextLen = len;
         
         // Set the expected authentication tag
         ret = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, TAG_SIZE,
                                    const_cast<uint8_t*>(tag));
         if (ret != 1) {
             qCCritical(MAVLinkCryptoLog) << "EVP_CTRL_GCM_SET_TAG failed";
             break;
         }
         
         // Finalize decryption and verify authentication tag
         ret = EVP_DecryptFinal_ex(ctx,
                                    reinterpret_cast<uint8_t*>(plaintext.data()) + len,
                                    &len);
         if (ret != 1) {
             // Authentication tag verification failed
             unsigned long err = ERR_get_error();
             char errBuf[256];
             ERR_error_string_n(err, errBuf, sizeof(errBuf));
             qCWarning(MAVLinkCryptoLog) << "Decryption/authentication failed:" << errBuf 
                                          << (usePQC ? "(PQC)" : "(Legacy)");
             EVP_CIPHER_CTX_free(ctx);
             return QByteArray();
         }
         
         plaintextLen += len;
         plaintext.resize(plaintextLen);
         
     } while (false);
     
     EVP_CIPHER_CTX_free(ctx);
     
     if (ret != 1) {
         return QByteArray();
     }
     
     // Verify decrypted data starts with MAVLink magic byte
     if (!plaintext.isEmpty()) {
         const uint8_t firstByte = static_cast<uint8_t>(plaintext[0]);
         if (firstByte != 0xFE && firstByte != 0xFD) {
             qCWarning(MAVLinkCryptoLog) << "Decrypted data doesn't start with MAVLink magic byte:"
                                          << QString::number(firstByte, 16);
             return QByteArray();
         }
     }
     
     return plaintext;
 #endif
 }
 
 QByteArray MAVLinkCrypto::encrypt(const QByteArray &plaintext, LinkInterface *linkInterface)
 {
 #ifndef QGC_OPENSSL_AVAILABLE
     Q_UNUSED(plaintext);
     Q_UNUSED(linkInterface);
     qCWarning(MAVLinkCryptoLog) << "OpenSSL not available - cannot encrypt";
     return QByteArray();
 #else
     if (plaintext.isEmpty()) {
         return QByteArray();
     }
 
     // Choose encryption key: Per-link PQC session key if available, otherwise legacy key
     const uint8_t* encryptionKey = nullptr;
     bool usePQC = false;
     
     // Debug: Show link and session key status
     qCDebug(MAVLinkCryptoLog) << "encrypt() called:";
     qCDebug(MAVLinkCryptoLog) << "  linkInterface =" << linkInterface;
     qCDebug(MAVLinkCryptoLog) << "  _linkHasSessionKey.value(link) =" << _linkHasSessionKey.value(linkInterface, false);
     qCDebug(MAVLinkCryptoLog) << "  _linkSessionKeys.contains(link) =" << _linkSessionKeys.contains(linkInterface);
     qCDebug(MAVLinkCryptoLog) << "  Total links with session keys:" << _linkHasSessionKey.size();
     
     // Debug: Show all links with session keys
     for (auto it = _linkHasSessionKey.constBegin(); it != _linkHasSessionKey.constEnd(); ++it) {
         qCDebug(MAVLinkCryptoLog) << "    Link" << it.key() << "→ hasKey:" << it.value();
     }
     
     if (linkInterface && _linkHasSessionKey.value(linkInterface, false) && _linkSessionKeys.contains(linkInterface)) {
         // Use per-link PQC session key
         encryptionKey = reinterpret_cast<const uint8_t*>(_linkSessionKeys[linkInterface].constData());
         usePQC = true;
         qCWarning(MAVLinkCryptoLog) << "✅ Using PQC session key for encryption on link" << linkInterface;
     } else if (hasValidKey()) {
         // Fallback to legacy pre-shared key
         encryptionKey = reinterpret_cast<const uint8_t*>(_key.constData());
         qCWarning(MAVLinkCryptoLog) << "Using legacy key for encryption (no PQC session for link" << linkInterface << ")";
     } else {
         qCWarning(MAVLinkCryptoLog) << "No encryption key available";
         return QByteArray();
     }
 
     // Generate random nonce (12 bytes for GCM)
     uint8_t nonce[NONCE_SIZE];
     if (RAND_bytes(nonce, NONCE_SIZE) != 1) {
         qCCritical(MAVLinkCryptoLog) << "Failed to generate random nonce";
         return QByteArray();
     }
 
     // Prepare output buffer for ciphertext (same size as plaintext for GCM)
     QByteArray ciphertext;
     ciphertext.resize(plaintext.size());
 
     // Create cipher context
     EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
     if (!ctx) {
         qCCritical(MAVLinkCryptoLog) << "Failed to create EVP context for encryption";
         return QByteArray();
     }
 
     int ret = 0;
     int len = 0;
     int ciphertextLen = 0;
 
     do {
         // Initialize encryption with AES-256-GCM
         ret = EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr,
                                   encryptionKey,
                                   nonce);
         if (ret != 1) {
             qCCritical(MAVLinkCryptoLog) << "EVP_EncryptInit_ex failed";
             break;
         }
 
         // Encrypt the plaintext
         ret = EVP_EncryptUpdate(ctx,
                                 reinterpret_cast<uint8_t*>(ciphertext.data()),
                                 &len,
                                 reinterpret_cast<const uint8_t*>(plaintext.constData()),
                                 plaintext.size());
         if (ret != 1) {
             qCCritical(MAVLinkCryptoLog) << "EVP_EncryptUpdate failed";
             break;
         }
         ciphertextLen = len;
 
         // Finalize encryption
         ret = EVP_EncryptFinal_ex(ctx,
                                    reinterpret_cast<uint8_t*>(ciphertext.data()) + len,
                                    &len);
         if (ret != 1) {
             qCCritical(MAVLinkCryptoLog) << "EVP_EncryptFinal_ex failed";
             break;
         }
         ciphertextLen += len;
 
     } while (false);
 
     if (ret != 1) {
         EVP_CIPHER_CTX_free(ctx);
         return QByteArray();
     }
 
     // Get the authentication tag
     uint8_t tag[TAG_SIZE];
     ret = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, TAG_SIZE, tag);
     EVP_CIPHER_CTX_free(ctx);
 
     if (ret != 1) {
         qCCritical(MAVLinkCryptoLog) << "EVP_CTRL_GCM_GET_TAG failed";
         return QByteArray();
     }
 
     ciphertext.resize(ciphertextLen);
 
     // Build encrypted packet: [4-byte length][12-byte nonce][ciphertext][16-byte tag]
     uint32_t length = NONCE_SIZE + ciphertextLen + TAG_SIZE;
     
     QByteArray encryptedPacket;
     encryptedPacket.reserve(LENGTH_FIELD_SIZE + length);
 
     // Length field (big-endian)
     uint8_t lengthBytes[LENGTH_FIELD_SIZE];
     qToBigEndian(length, lengthBytes);
     encryptedPacket.append(reinterpret_cast<const char*>(lengthBytes), LENGTH_FIELD_SIZE);
 
     // Nonce
     encryptedPacket.append(reinterpret_cast<const char*>(nonce), NONCE_SIZE);
 
     // Ciphertext
     encryptedPacket.append(ciphertext);
 
     // Authentication tag
     encryptedPacket.append(reinterpret_cast<const char*>(tag), TAG_SIZE);
 
     qCDebug(MAVLinkCryptoLog) << "Encrypted packet:" 
                                << plaintext.size() << "bytes ->" << encryptedPacket.size() << "bytes"
                                << (usePQC ? "(PQC)" : "(Legacy)");
 
     return encryptedPacket;
 #endif
 }
 
 void MAVLinkCrypto::resetStatistics()
 {
     _stats = Statistics();
     qCDebug(MAVLinkCryptoLog) << "Statistics reset";
 }
 
 bool MAVLinkCrypto::isLinkEncrypted(LinkInterface *link) const
 {
     bool result = _linkEncryptionStatus.value(link, false);
     //qCInfo(MAVLinkCryptoLog) << "🔍 isLinkEncrypted: link=" << (void*)link << "result=" << result 
     //                          << "mapSize=" << _linkEncryptionStatus.size()
     //                          << "keys:" << _linkEncryptionStatus.keys();
     return result;
 }
 
 void MAVLinkCrypto::setLinkEncrypted(LinkInterface *link, bool encrypted)
 {
     if (link) {
         bool existsInMap = _linkEncryptionStatus.contains(link);
         bool wasEncrypted = _linkEncryptionStatus.value(link, false);
         
         //qCInfo(MAVLinkCryptoLog) << "📝 setLinkEncrypted ENTRY: link=" << (void*)link 
         //         << "encrypted=" << encrypted
         //         << "existsInMap=" << existsInMap
         //         << "wasEncrypted=" << wasEncrypted
         //         << "mapSize=" << _linkEncryptionStatus.size();
         
         _linkEncryptionStatus[link] = encrypted;
         
         // Only log state changes
         if (encrypted && !wasEncrypted) {
             qCInfo(MAVLinkCryptoLog) << "  → State change: PLAIN → ENCRYPTED" << "link=" << (void*)link;
         } else if (!encrypted && wasEncrypted) {
             qCInfo(MAVLinkCryptoLog) << "  → State change: ENCRYPTED → PLAIN" << "link=" << (void*)link;
         } else {
             //qCInfo(MAVLinkCryptoLog) << "  → No state change (already" << (encrypted ? "ENCRYPTED" : "PLAIN") << ")";
         }
     }
 }
 
 // ============================================================================
 // PQC Hybrid Crypto Key Exchange Implementation
 // ============================================================================
 
 bool MAVLinkCrypto::generateKeyPair()
 {
     if (!_pqcContext) {
         qCWarning(MAVLinkCryptoLog) << "PQC context not initialized";
         return false;
     }
     
     uint8_t kemPublic[PQC_KEM_PUBLIC_KEY_LEN];
     uint8_t ecdhPublic[PQC_ECDH_PUBLIC_KEY_LEN];
     size_t kemPublicLen = sizeof(kemPublic);
     size_t ecdhPublicLen = sizeof(ecdhPublic);
     
     int result = pqc_generate_keypair(_pqcContext, 
                                        kemPublic, &kemPublicLen,
                                        ecdhPublic, &ecdhPublicLen);
     
     if (result != PQC_SUCCESS) {
         qCWarning(MAVLinkCryptoLog) << "PQC keypair generation failed:" 
                                      << pqc_error_string(result);
         return false;
     }
     
     // Store public keys
     _kemPublicKey = QByteArray(reinterpret_cast<const char*>(kemPublic), kemPublicLen);
     _ecdhPublicKey = QByteArray(reinterpret_cast<const char*>(ecdhPublic), ecdhPublicLen);
     
     qCInfo(MAVLinkCryptoLog) << "PQC keypair generated successfully";
     qCInfo(MAVLinkCryptoLog) << "  KEM public key size:" << kemPublicLen;
     qCInfo(MAVLinkCryptoLog) << "  ECDH public key size:" << ecdhPublicLen;
     
     return true;
 }
 
 QByteArray MAVLinkCrypto::getKemPublicKey() const
 {
     return _kemPublicKey;
 }
 
 QByteArray MAVLinkCrypto::getEcdhPublicKey() const
 {
     return _ecdhPublicKey;
 }
 
 bool MAVLinkCrypto::encapsulateKeyExchange(LinkInterface *linkInterface,
                                             const QByteArray &peerKemPublic, 
                                             const QByteArray &peerEcdhPublic,
                                             QByteArray &kemCiphertext,
                                             QByteArray &ecdhPublic)
 {
     if (!linkInterface) {
         qCWarning(MAVLinkCryptoLog) << "Invalid link parameter";
         return false;
     }
     
     if (!_pqcContext) {
         qCWarning(MAVLinkCryptoLog) << "PQC context not initialized";
         return false;
     }
     
     if (peerKemPublic.size() != PQC_KEM_PUBLIC_KEY_LEN) {
         qCWarning(MAVLinkCryptoLog) << "Invalid peer KEM public key size:" << peerKemPublic.size();
         return false;
     }
     
     if (peerEcdhPublic.size() != PQC_ECDH_PUBLIC_KEY_LEN) {
         qCWarning(MAVLinkCryptoLog) << "Invalid peer ECDH public key size:" << peerEcdhPublic.size();
         return false;
     }
     
     uint8_t kemCt[PQC_KEM_CIPHERTEXT_LEN];
     uint8_t ecdhPub[PQC_ECDH_PUBLIC_KEY_LEN];
     uint8_t hybridKey[PQC_HYBRID_KEY_LEN];
     size_t kemCtLen = sizeof(kemCt);
     size_t ecdhPubLen = sizeof(ecdhPub);
     
     int result = pqc_encapsulate(_pqcContext,
                                   reinterpret_cast<const uint8_t*>(peerKemPublic.constData()),
                                   peerKemPublic.size(),
                                   reinterpret_cast<const uint8_t*>(peerEcdhPublic.constData()),
                                   peerEcdhPublic.size(),
                                   kemCt, &kemCtLen,
                                   ecdhPub, &ecdhPubLen,
                                   hybridKey);
     
     if (result != PQC_SUCCESS) {
         qCWarning(MAVLinkCryptoLog) << "PQC encapsulation failed:" 
                                      << pqc_error_string(result);
         return false;
     }
     
     // Store session key for this specific link
     QByteArray sessionKey(reinterpret_cast<const char*>(hybridKey), PQC_HYBRID_KEY_LEN);
     _linkSessionKeys[linkInterface] = sessionKey;
     _linkHasSessionKey[linkInterface] = true;
     
     // Prepare output
     kemCiphertext = QByteArray(reinterpret_cast<const char*>(kemCt), kemCtLen);
     ecdhPublic = QByteArray(reinterpret_cast<const char*>(ecdhPub), ecdhPubLen);
     
     qCInfo(MAVLinkCryptoLog) << "PQC key exchange encapsulation successful for link";
     qCInfo(MAVLinkCryptoLog) << "  Session key established";
     
     // Clear sensitive data
     memset(hybridKey, 0, sizeof(hybridKey));
     
     return true;
 }
 
 bool MAVLinkCrypto::decapsulateKeyExchange(LinkInterface *linkInterface,
                                             const QByteArray &kemCiphertext,
                                             const QByteArray &peerEcdhPublic)
 {
     if (!linkInterface) {
         qCWarning(MAVLinkCryptoLog) << "Invalid link parameter";
         return false;
     }
     
     if (!_pqcContext) {
         qCWarning(MAVLinkCryptoLog) << "PQC context not initialized";
         return false;
     }
     
     if (kemCiphertext.size() != PQC_KEM_CIPHERTEXT_LEN) {
         qCWarning(MAVLinkCryptoLog) << "Invalid KEM ciphertext size:" << kemCiphertext.size();
         return false;
     }
     
     if (peerEcdhPublic.size() != PQC_ECDH_PUBLIC_KEY_LEN) {
         qCWarning(MAVLinkCryptoLog) << "Invalid peer ECDH public key size:" << peerEcdhPublic.size();
         return false;
     }
     
     uint8_t hybridKey[PQC_HYBRID_KEY_LEN];
     
     int result = pqc_decapsulate(_pqcContext,
                                   reinterpret_cast<const uint8_t*>(kemCiphertext.constData()),
                                   kemCiphertext.size(),
                                   reinterpret_cast<const uint8_t*>(peerEcdhPublic.constData()),
                                   peerEcdhPublic.size(),
                                   hybridKey);
     
     if (result != PQC_SUCCESS) {
         qCWarning(MAVLinkCryptoLog) << "PQC decapsulation failed:" 
                                      << pqc_error_string(result);
         return false;
     }
     
     // Store session key for this specific link
     QByteArray sessionKey(reinterpret_cast<const char*>(hybridKey), PQC_HYBRID_KEY_LEN);
     _linkSessionKeys[linkInterface] = sessionKey;
     _linkHasSessionKey[linkInterface] = true;
     
     qCWarning(MAVLinkCryptoLog) << "PQC key exchange decapsulation successful for link";
     qCWarning(MAVLinkCryptoLog) << "  Session key established";
     
     // Clear sensitive data
     memset(hybridKey, 0, sizeof(hybridKey));
     
     return true;
 }
 
 bool MAVLinkCrypto::hasSessionKey(LinkInterface *linkInterface) const
 {
     if (!linkInterface) {
         // Check if any link has a session key
         return !_linkHasSessionKey.isEmpty() && _linkHasSessionKey.values().contains(true);
     }
     return _linkHasSessionKey.value(linkInterface, false);
 }
 
 void MAVLinkCrypto::clearSessionKey(LinkInterface *linkInterface)
 {
     if (!linkInterface) {
         // Clear all session keys
         for (auto it = _linkSessionKeys.begin(); it != _linkSessionKeys.end(); ++it) {
             it.value().fill(0);  // Clear sensitive data
         }
         _linkSessionKeys.clear();
         _linkHasSessionKey.clear();
         qCInfo(MAVLinkCryptoLog) << "All session keys cleared";
     } else {
         // Clear specific link's session key
         if (_linkSessionKeys.contains(linkInterface)) {
             _linkSessionKeys[linkInterface].fill(0);  // Clear sensitive data
             _linkSessionKeys.remove(linkInterface);
         }
         _linkHasSessionKey.remove(linkInterface);
         qCInfo(MAVLinkCryptoLog) << "Session key cleared for link";
     }
 }
 
 // ============================================================================
 // PQC Key Persistence Implementation
 // ============================================================================
 
 QString MAVLinkCrypto::getKeyStoragePath() const
 {
     QString dataLocation = QStandardPaths::writableLocation(QStandardPaths::AppDataLocation);
     QDir dir(dataLocation);
     if (!dir.exists()) {
         dir.mkpath(".");
     }
     return dir.filePath("pqc_keypair.dat");
 }
 
 bool MAVLinkCrypto::loadOrGenerateKeyPair()
 {
     qCInfo(MAVLinkCryptoLog) << "=== Initializing PQC keypair ===";
     
     // Try to generate keypair - the pqc_hybrid_crypto library will handle
     // loading OQS provider and will gracefully fail if not available
     if (!generateKeyPair()) {
         qCInfo(MAVLinkCryptoLog) << "PQC key exchange not available";
         qCInfo(MAVLinkCryptoLog) << "  ML-KEM (Kyber) support not found";
         qCInfo(MAVLinkCryptoLog) << "  Use setKeyFromHex() to configure pre-shared key instead";
         return false;
     }
     
     // Save the newly generated keypair
     if (!saveKeyPair()) {
         qCWarning(MAVLinkCryptoLog) << "Failed to save keypair";
         // Continue anyway - keypair is still usable in memory
     } else {
         qCInfo(MAVLinkCryptoLog) << "✓ Keypair saved to storage";
     }
     
     return true;
 }
 
 bool MAVLinkCrypto::hasSavedKeyPair() const
 {
     QString keyPath = getKeyStoragePath();
     return QFile::exists(keyPath);
 }
 
 bool MAVLinkCrypto::saveKeyPair()
 {
     if (_kemPublicKey.isEmpty() || _ecdhPublicKey.isEmpty()) {
         qCWarning(MAVLinkCryptoLog) << "No keypair to save (public keys empty)";
         return false;
     }
     
     if (!_pqcContext || !_pqcContext->kem_keypair || !_pqcContext->ecdh_keypair) {
         qCWarning(MAVLinkCryptoLog) << "PQC context or keypairs not initialized";
         return false;
     }
     
     // Extract private keys from EVP_PKEY structures
     // Note: This requires OpenSSL functions to serialize the keys
     
     // For KEM private key (skip if not available)
     if (_pqcContext->kem_keypair) {
         size_t kemPrivLen = 0;
         if (EVP_PKEY_get_raw_private_key(_pqcContext->kem_keypair, nullptr, &kemPrivLen)) {
             QByteArray kemPrivate;
             kemPrivate.resize(kemPrivLen);
             if (EVP_PKEY_get_raw_private_key(_pqcContext->kem_keypair, 
                                            reinterpret_cast<uint8_t*>(kemPrivate.data()), 
                                            &kemPrivLen)) {
                 _kemPrivateKey = kemPrivate;
             }
         }
     }
     
     // For ECDH private key
     size_t ecdhPrivLen = 0;
     if (!EVP_PKEY_get_raw_private_key(_pqcContext->ecdh_keypair, nullptr, &ecdhPrivLen)) {
         qCWarning(MAVLinkCryptoLog) << "Failed to get ECDH private key size";
         return false;
     }
     
     QByteArray ecdhPrivate;
     ecdhPrivate.resize(ecdhPrivLen);
     if (!EVP_PKEY_get_raw_private_key(_pqcContext->ecdh_keypair, 
                                        reinterpret_cast<uint8_t*>(ecdhPrivate.data()), 
                                        &ecdhPrivLen)) {
         qCWarning(MAVLinkCryptoLog) << "Failed to extract ECDH private key";
         return false;
     }
     
     _ecdhPrivateKey = ecdhPrivate;
     
     // Save to file
     return saveKeysToStorage();
 }
 
 bool MAVLinkCrypto::saveKeysToStorage()
 {
     QString keyPath = getKeyStoragePath();
     
     QFile file(keyPath);
     if (!file.open(QIODevice::WriteOnly)) {
         qCWarning(MAVLinkCryptoLog) << "Failed to open key storage file for writing:" << keyPath;
         return false;
     }
     
     QDataStream stream(&file);
     stream.setVersion(QDataStream::Qt_6_0);
     
     // Write format version
     stream << quint32(1); // Version 1
     
     // Write key data
     stream << _kemPublicKey;
     stream << _kemPrivateKey;
     stream << _ecdhPublicKey;
     stream << _ecdhPrivateKey;
     
     file.close();
     
     // Set secure permissions (owner read/write only)
     file.setPermissions(QFile::ReadOwner | QFile::WriteOwner);
     
     qCInfo(MAVLinkCryptoLog) << "Keypair saved to:" << keyPath;
     qCInfo(MAVLinkCryptoLog) << "  KEM public:" << _kemPublicKey.size() << "bytes";
     qCInfo(MAVLinkCryptoLog) << "  KEM private:" << _kemPrivateKey.size() << "bytes";
     qCInfo(MAVLinkCryptoLog) << "  ECDH public:" << _ecdhPublicKey.size() << "bytes";
     qCInfo(MAVLinkCryptoLog) << "  ECDH private:" << _ecdhPrivateKey.size() << "bytes";
     
     return true;
 }
 
 bool MAVLinkCrypto::loadKeysFromStorage()
 {
     QString keyPath = getKeyStoragePath();
     
     QFile file(keyPath);
     if (!file.open(QIODevice::ReadOnly)) {
         qCWarning(MAVLinkCryptoLog) << "Failed to open key storage file for reading:" << keyPath;
         return false;
     }
     
     QDataStream stream(&file);
     stream.setVersion(QDataStream::Qt_6_0);
     
     // Read format version
     quint32 version;
     stream >> version;
     
     if (version != 1) {
         qCWarning(MAVLinkCryptoLog) << "Unsupported key storage version:" << version;
         file.close();
         return false;
     }
     
     // Read key data
     QByteArray kemPub, kemPriv, ecdhPub, ecdhPriv;
     stream >> kemPub >> kemPriv >> ecdhPub >> ecdhPriv;
     
     file.close();
     
     // Validate sizes
     if (kemPub.size() != PQC_KEM_PUBLIC_KEY_LEN) {
         qCWarning(MAVLinkCryptoLog) << "Invalid KEM public key size:" << kemPub.size();
         return false;
     }
     
     if (ecdhPub.size() != PQC_ECDH_PUBLIC_KEY_LEN) {
         qCWarning(MAVLinkCryptoLog) << "Invalid ECDH public key size:" << ecdhPub.size();
         return false;
     }
     
     // Reconstruct EVP_PKEY structures from raw keys
     if (!_pqcContext) {
         qCWarning(MAVLinkCryptoLog) << "PQC context not initialized";
         return false;
     }
     
     // Free existing keypairs if any
     if (_pqcContext->kem_keypair) {
         EVP_PKEY_free(_pqcContext->kem_keypair);
         _pqcContext->kem_keypair = nullptr;
     }
     if (_pqcContext->ecdh_keypair) {
         EVP_PKEY_free(_pqcContext->ecdh_keypair);
         _pqcContext->ecdh_keypair = nullptr;
     }
     
     // Reconstruct KEM keypair (only if PQC support is available)
     // Note: We can't reconstruct KEM keys without OQS provider as EVP_PKEY_KEM is OQS-specific
     _pqcContext->kem_keypair = nullptr;
     qCInfo(MAVLinkCryptoLog) << "Skipping KEM keypair reconstruction (requires OQS provider at runtime)";
     
     // Reconstruct ECDH keypair
     _pqcContext->ecdh_keypair = EVP_PKEY_new_raw_private_key(
         EVP_PKEY_X25519,
         nullptr,
         reinterpret_cast<const uint8_t*>(ecdhPriv.constData()),
         ecdhPriv.size()
     );
     
     if (!_pqcContext->ecdh_keypair) {
         qCWarning(MAVLinkCryptoLog) << "Failed to reconstruct ECDH keypair from private key";
         EVP_PKEY_free(_pqcContext->kem_keypair);
         _pqcContext->kem_keypair = nullptr;
         return false;
     }
     
     // Store keys in memory
     _kemPublicKey = kemPub;
     _kemPrivateKey = kemPriv;
     _ecdhPublicKey = ecdhPub;
     _ecdhPrivateKey = ecdhPriv;
     
     _pqcContext->keypair_generated = 1;
     
     qCInfo(MAVLinkCryptoLog) << "Keypair loaded from:" << keyPath;
     qCInfo(MAVLinkCryptoLog) << "  KEM public:" << _kemPublicKey.size() << "bytes";
     qCInfo(MAVLinkCryptoLog) << "  ECDH public:" << _ecdhPublicKey.size() << "bytes";
     
     return true;
 }
 
 bool MAVLinkCrypto::exportKeyPair(const QString &filePath) const
 {
     if (_kemPublicKey.isEmpty() || _ecdhPublicKey.isEmpty() ||
         _kemPrivateKey.isEmpty() || _ecdhPrivateKey.isEmpty()) {
         qCWarning(MAVLinkCryptoLog) << "No complete keypair to export";
         return false;
     }
     
     QFile file(filePath);
     if (!file.open(QIODevice::WriteOnly)) {
         qCWarning(MAVLinkCryptoLog) << "Failed to open export file:" << filePath;
         return false;
     }
     
     QDataStream stream(&file);
     stream.setVersion(QDataStream::Qt_6_0);
     
     // Write header
     stream << QByteArray("QGCPQCKEY"); // Magic
     stream << quint32(1); // Version
     
     // Write keys
     stream << _kemPublicKey;
     stream << _kemPrivateKey;
     stream << _ecdhPublicKey;
     stream << _ecdhPrivateKey;
     
     file.close();
     
     // Set secure permissions
     file.setPermissions(QFile::ReadOwner | QFile::WriteOwner);
     
     qCInfo(MAVLinkCryptoLog) << "Keypair exported to:" << filePath;
     
     return true;
 }
 
 bool MAVLinkCrypto::importKeyPair(const QString &filePath)
 {
     QFile file(filePath);
     if (!file.open(QIODevice::ReadOnly)) {
         qCWarning(MAVLinkCryptoLog) << "Failed to open import file:" << filePath;
         return false;
     }
     
     QDataStream stream(&file);
     stream.setVersion(QDataStream::Qt_6_0);
     
     // Read and validate header
     QByteArray magic;
     quint32 version;
     stream >> magic >> version;
     
     if (magic != "QGCPQCKEY") {
         qCWarning(MAVLinkCryptoLog) << "Invalid keypair file format";
         file.close();
         return false;
     }
     
     if (version != 1) {
         qCWarning(MAVLinkCryptoLog) << "Unsupported keypair file version:" << version;
         file.close();
         return false;
     }
     
     // Read keys
     QByteArray kemPub, kemPriv, ecdhPub, ecdhPriv;
     stream >> kemPub >> kemPriv >> ecdhPub >> ecdhPriv;
     
     file.close();
     
     // Validate and reconstruct (reuse loadKeysFromStorage logic)
     // Store temporarily and use loadKeysFromStorage
     QString tempPath = getKeyStoragePath() + ".import";
     QFile tempFile(tempPath);
     if (!tempFile.open(QIODevice::WriteOnly)) {
         return false;
     }
     
     QDataStream tempStream(&tempFile);
     tempStream.setVersion(QDataStream::Qt_6_0);
     tempStream << quint32(1) << kemPub << kemPriv << ecdhPub << ecdhPriv;
     tempFile.close();
     
     // Backup current keys if any
     QString backupPath = getKeyStoragePath() + ".backup";
     if (QFile::exists(getKeyStoragePath())) {
         QFile::remove(backupPath);
         QFile::copy(getKeyStoragePath(), backupPath);
     }
     
     // Move imported file to storage location
     QFile::remove(getKeyStoragePath());
     if (!QFile::rename(tempPath, getKeyStoragePath())) {
         qCWarning(MAVLinkCryptoLog) << "Failed to move imported keypair to storage";
         // Restore backup
         if (QFile::exists(backupPath)) {
             QFile::copy(backupPath, getKeyStoragePath());
         }
         return false;
     }
     
     // Load the imported keys
     if (!loadKeysFromStorage()) {
         qCWarning(MAVLinkCryptoLog) << "Failed to load imported keypair";
         // Restore backup
         if (QFile::exists(backupPath)) {
             QFile::remove(getKeyStoragePath());
             QFile::copy(backupPath, getKeyStoragePath());
             loadKeysFromStorage();
         }
         return false;
     }
     
     qCInfo(MAVLinkCryptoLog) << "Keypair imported successfully from:" << filePath;
     
     // Clean up backup
     QFile::remove(backupPath);
     
     return true;
 }
 