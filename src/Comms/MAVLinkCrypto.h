/****************************************************************************
 *
 * (c) 2009-2024 QGROUNDCONTROL PROJECT <http://www.qgroundcontrol.org>
 *
 * QGroundControl is licensed according to the terms in the file
 * COPYING.md in the root of the source code directory.
 *
 ****************************************************************************/

 #pragma once

 #include <QtCore/QByteArray>
 #include <QtCore/QHash>
 #include <QtCore/QLoggingCategory>
 #include <QtCore/QObject>
 #include <QtCore/QString>
 
 extern "C" {
 #include "pqc_hybrid_crypto.h"
 }
 
 Q_DECLARE_LOGGING_CATEGORY(MAVLinkCryptoLog)
 
 class LinkInterface;
 
 /// MAVLink message encryption/decryption using PQC Hybrid Crypto
 /// Post-Quantum Cryptography with ML-KEM (Kyber768) + X25519 ECDHE + AES-256-GCM
 /// Packet format: [4-byte length][12-byte nonce][ciphertext][16-byte tag]
 class MAVLinkCrypto : public QObject
 {
     Q_OBJECT
 
 public:
     /// Constructs a MAVLinkCrypto object.
     ///     @param parent The parent QObject.
     explicit MAVLinkCrypto(QObject *parent = nullptr);
 
     /// Destructor for the MAVLinkCrypto class.
     ~MAVLinkCrypto();
 
     /// Set the encryption key from hexadecimal string
     ///     @param keyHex Hexadecimal string representation of 32-byte key
     ///     @return true if key was valid and set successfully
     bool setKeyFromHex(const QString &keyHex);
 
     /// Set the encryption key from raw bytes
     ///     @param key 32-byte encryption key
     ///     @return true if key was valid and set successfully
     bool setKey(const QByteArray &key);
 
     /// Get the current encryption key as hexadecimal string
     ///     @return Hexadecimal string representation of key
     QString getKeyHex() const;
 
     /// Check if a valid encryption key is set
     ///     @return true if key is set and valid
     bool hasValidKey() const;
 
     /// Check if data appears to be an encrypted packet
     ///     @param data Raw data to check
     ///     @return true if data appears to be encrypted
     static bool isEncryptedPacket(const QByteArray &data);
 
     /// Decrypt a packet if it's encrypted, otherwise return original data
     ///     @param data Raw data (may be encrypted or plain MAVLink)
     ///     @param link Link interface (for logging purposes)
     ///     @param isEncrypted Output parameter indicating if packet was encrypted
     ///     @return Decrypted data or original data if not encrypted
     QByteArray decryptIfEncrypted(const QByteArray &data, LinkInterface *link, bool *isEncrypted = nullptr);
 
     /// Decrypt an encrypted packet
     ///     @param encryptedPacket Encrypted packet data
     ///     @param linkInterface Link interface (for per-link session keys), nullptr for legacy key
     ///     @return Decrypted MAVLink message bytes, empty if decryption fails
     QByteArray decrypt(const QByteArray &encryptedPacket, LinkInterface *linkInterface = nullptr);
 
     /// Encrypt a MAVLink packet
     ///     @param plaintext Raw MAVLink message bytes
     ///     @param linkInterface Link interface (for per-link session keys), nullptr for legacy key
     ///     @return Encrypted packet in format [length][nonce][ciphertext][tag], empty if encryption fails
     QByteArray encrypt(const QByteArray &plaintext, LinkInterface *linkInterface = nullptr);
 
     /// Enable/disable encryption
     ///     @param enabled true to enable encryption
     void setEnabled(bool enabled) { _enabled = enabled; }
 
     /// Check if encryption is enabled
     ///     @return true if encryption is enabled
     bool isEnabled() const { return _enabled; }
 
     /// Get encryption statistics
     struct Statistics {
         quint64 totalPackets = 0;
         quint64 encryptedPackets = 0;
         quint64 plainPackets = 0;
         quint64 decryptionSuccesses = 0;
         quint64 decryptionFailures = 0;
         quint64 totalBytesReceived = 0;
         quint64 totalBytesDecrypted = 0;
     };
 
     /// Get current statistics
     ///     @return Copy of current statistics
     Statistics getStatistics() const { return _stats; }
 
     /// Reset statistics
     void resetStatistics();
 
     /// Check if last processed packet was encrypted
     ///     @return true if last packet was encrypted
     bool lastPacketWasEncrypted() const { return _lastPacketWasEncrypted; }
 
     /// Check if a specific link is using encryption
     ///     @param link Link interface to check
     ///     @return true if link is receiving encrypted packets
     bool isLinkEncrypted(LinkInterface *link) const;
 
     /// Set encryption status for a specific link
     ///     @param link Link interface
     ///     @param encrypted true if link is using encryption
     void setLinkEncrypted(LinkInterface *link, bool encrypted);
 
     // ========================================================================
     // PQC Hybrid Crypto Key Exchange Methods
     // ========================================================================
 
     /// Generate ML-KEM and X25519 key pairs (Server/Receiver side)
     ///     @return true if keypair generation succeeded
     bool generateKeyPair();
 
     /// Load existing keypair from persistent storage
     /// If no keypair exists, generates a new one
     ///     @return true if keypair is loaded or generated successfully
     bool loadOrGenerateKeyPair();
 
     /// Save current keypair to persistent storage
     ///     @return true if save succeeded
     bool saveKeyPair();
 
     /// Check if a persistent keypair exists
     ///     @return true if saved keypair exists
     bool hasSavedKeyPair() const;
 
     /// Export keypair to file (for backup or transfer)
     ///     @param filePath Path to export file
     ///     @return true if export succeeded
     bool exportKeyPair(const QString &filePath) const;
 
     /// Import keypair from file
     ///     @param filePath Path to import file
     ///     @return true if import succeeded
     bool importKeyPair(const QString &filePath);
 
     /// Get the KEM public key (for sharing with peer)
     ///     @return KEM public key bytes
     QByteArray getKemPublicKey() const;
 
     /// Get the ECDH public key (for sharing with peer)
     ///     @return ECDH public key bytes
     QByteArray getEcdhPublicKey() const;
 
     /// Encapsulate to peer's public keys (Client/Sender side)
     /// This derives a shared session key for encryption with specific link
     ///     @param linkInterface Link interface for this key exchange
     ///     @param peerKemPublic Peer's ML-KEM public key
     ///     @param peerEcdhPublic Peer's X25519 public key
     ///     @param kemCiphertext Output: KEM ciphertext to send to peer
     ///     @param ecdhPublic Output: Our ephemeral ECDH public key to send to peer
     ///     @return true if encapsulation succeeded and session key is ready
     bool encapsulateKeyExchange(LinkInterface *linkInterface,
                                  const QByteArray &peerKemPublic, 
                                  const QByteArray &peerEcdhPublic,
                                  QByteArray &kemCiphertext,
                                  QByteArray &ecdhPublic);
 
     /// Decapsulate from ciphertext and peer's ECDH key (Server/Receiver side)
     /// This derives the same shared session key for decryption with specific link
     ///     @param linkInterface Link interface for this key exchange
     ///     @param kemCiphertext KEM ciphertext from peer
     ///     @param peerEcdhPublic Peer's ephemeral X25519 public key
     ///     @return true if decapsulation succeeded and session key is ready
     bool decapsulateKeyExchange(LinkInterface *linkInterface,
                                  const QByteArray &kemCiphertext,
                                  const QByteArray &peerEcdhPublic);
 
     /// Check if a session key has been established for a specific link
     ///     @param linkInterface Link interface to check, nullptr to check if any link has a key
     ///     @return true if session key is available for this link
     bool hasSessionKey(LinkInterface *linkInterface) const;
 
     /// Clear the session key for a specific link (forces new key exchange)
     ///     @param linkInterface Link interface, or nullptr to clear all
     void clearSessionKey(LinkInterface *linkInterface = nullptr);
 
 signals:
     /// Emitted when decryption fails
     void decryptionError(const QString &error);
 
     /// Emitted when statistics are updated (every 100 packets)
     void statisticsUpdated(quint64 totalPackets, quint64 encryptedPackets, quint64 failures);
 
     /// Emitted when a packet is processed with encryption status
     void packetProcessed(bool wasEncrypted);
 
 private:
     /// Initialize OpenSSL (if needed)
     static void initOpenSSL();
 
     /// Buffer for accumulating partial encrypted packets
     QByteArray _buffer;
 
     /// Encryption key (32 bytes for AES-256) - LEGACY: for backwards compatibility
     QByteArray _key;
 
     /// PQC Hybrid Crypto Context
     pqc_crypto_ctx_t* _pqcContext = nullptr;
 
     /// Derived session keys from PQC key exchange (per-link)
     QHash<LinkInterface*, QByteArray> _linkSessionKeys;
 
     /// Track which links have completed key exchange
     QHash<LinkInterface*, bool> _linkHasSessionKey;
 
     /// Public keys (for sharing with peer)
     QByteArray _kemPublicKey;
     QByteArray _ecdhPublicKey;
 
     /// Private key storage (serialized for persistence)
     QByteArray _kemPrivateKey;
     QByteArray _ecdhPrivateKey;
 
     /// Helper methods for key persistence
     QString getKeyStoragePath() const;
     bool loadKeysFromStorage();
     bool saveKeysToStorage();
 
     /// Whether encryption is enabled
     bool _enabled = false;
 
     /// Whether last processed packet was encrypted
     bool _lastPacketWasEncrypted = false;
 
     /// Per-link encryption status tracking
     QHash<LinkInterface*, bool> _linkEncryptionStatus;
 
     /// Statistics
     Statistics _stats;
 
     /// OpenSSL initialization flag
     static bool _opensslInitialized;
 
     // Encrypted packet format constants
     static constexpr int ENCRYPTED_MIN_SIZE = 32;  // 4 + 12 + 0 + 16
     static constexpr int LENGTH_FIELD_SIZE = 4;
     static constexpr int NONCE_SIZE = 12;
     static constexpr int TAG_SIZE = 16;
     static constexpr int OVERHEAD_SIZE = LENGTH_FIELD_SIZE + NONCE_SIZE + TAG_SIZE;
 };
 
 