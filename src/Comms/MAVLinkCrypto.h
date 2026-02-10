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

Q_DECLARE_LOGGING_CATEGORY(MAVLinkCryptoLog)

class LinkInterface;

/// MAVLink message encryption/decryption using AES-256-GCM
/// Matches the encryption format from the Python proxy:
/// [4-byte length][12-byte nonce][ciphertext][16-byte tag]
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
    ///     @return Decrypted MAVLink message bytes, empty if decryption fails
    QByteArray decrypt(const QByteArray &encryptedPacket);

    /// Encrypt a MAVLink packet
    ///     @param plaintext Raw MAVLink message bytes
    ///     @return Encrypted packet in format [length][nonce][ciphertext][tag], empty if encryption fails
    QByteArray encrypt(const QByteArray &plaintext);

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

    /// Encryption key (32 bytes for AES-256)
    QByteArray _key;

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

