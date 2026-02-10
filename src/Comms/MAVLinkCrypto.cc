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
#include <QtEndian>

#ifdef QGC_OPENSSL_AVAILABLE
#include <openssl/evp.h>
#include <openssl/err.h>
#include <openssl/rand.h>
#endif

QGC_LOGGING_CATEGORY(MAVLinkCryptoLog, "Comms.MAVLinkCrypto")

bool MAVLinkCrypto::_opensslInitialized = false;

MAVLinkCrypto::MAVLinkCrypto(QObject *parent)
    : QObject(parent)
{
    qCDebug(MAVLinkCryptoLog) << "MAVLinkCrypto created";
    initOpenSSL();
}

MAVLinkCrypto::~MAVLinkCrypto()
{
    qCDebug(MAVLinkCryptoLog) << "MAVLinkCrypto destroyed";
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
    QByteArray decrypted = decrypt(data);
    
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

QByteArray MAVLinkCrypto::decrypt(const QByteArray &encryptedPacket)
{
#ifndef QGC_OPENSSL_AVAILABLE
    Q_UNUSED(encryptedPacket);
    qCWarning(MAVLinkCryptoLog) << "OpenSSL not available - cannot decrypt";
    return QByteArray();
#else
    if (encryptedPacket.size() < ENCRYPTED_MIN_SIZE) {
        qCWarning(MAVLinkCryptoLog) << "Packet too small for encrypted format:" << encryptedPacket.size();
        return QByteArray();
    }

    if (!hasValidKey()) {
        qCWarning(MAVLinkCryptoLog) << "No decryption key set";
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
                                  reinterpret_cast<const uint8_t*>(_key.constData()),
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
            qCWarning(MAVLinkCryptoLog) << "Decryption/authentication failed:" << errBuf;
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

QByteArray MAVLinkCrypto::encrypt(const QByteArray &plaintext)
{
#ifndef QGC_OPENSSL_AVAILABLE
    Q_UNUSED(plaintext);
    qCWarning(MAVLinkCryptoLog) << "OpenSSL not available - cannot encrypt";
    return QByteArray();
#else
    if (plaintext.isEmpty()) {
        return QByteArray();
    }

    if (!hasValidKey()) {
        qCWarning(MAVLinkCryptoLog) << "No encryption key set";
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
                                  reinterpret_cast<const uint8_t*>(_key.constData()),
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
                               << plaintext.size() << "bytes ->" << encryptedPacket.size() << "bytes";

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

