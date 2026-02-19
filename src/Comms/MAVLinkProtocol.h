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
 #include <QtCore/QLoggingCategory>
 #include <QtCore/QObject>
 #include <QtCore/QString>
 
 #include "LinkInterface.h"
 #include "MAVLinkLib.h"
 
 class QGCTemporaryFile;
 class MAVLinkCrypto;
 
 Q_DECLARE_LOGGING_CATEGORY(MAVLinkProtocolLog)
 
 /// MAVLink micro air vehicle protocol reference implementation.
 /// MAVLink is a generic communication protocol for micro air vehicles.
 /// for more information, please see the official website: https://mavlink.io
 class MAVLinkProtocol : public QObject
 {
     Q_OBJECT
 
 public:
     /// Constructs an MAVLinkProtocol object.
     ///     @param parent The parent QObject.
     explicit MAVLinkProtocol(QObject *parent = nullptr);
 
     /// Destructor for the MAVLinkProtocol class.
     ~MAVLinkProtocol();
 
     /// Gets the singleton instance of MAVLinkProtocol.
     ///     @return The singleton instance.
     static MAVLinkProtocol *instance();
 
     void init();
 
     /// Get the human-friendly name of this protocol
     static QString getName() { return QStringLiteral("MAVLink protocol"); }
 
     /// Get the system id of this application
     int getSystemId() const;
 
     /// Get the component id of this application
     static int getComponentId() { return MAV_COMP_ID_MISSIONPLANNER; }
 
     /// Get the protocol version
     static int getVersion() { return MAVLINK_VERSION; }
 
     /// Get the currently configured protocol version
     unsigned getCurrentVersion() const { return _currentVersion; }
 
     /// Reset the counters for all metadata for this link.
     void resetMetadataForLink(LinkInterface *link);
 
     /// Suspend/Restart logging during replay.
     void suspendLogForReplay(bool suspend) { _logSuspendReplay = suspend; }
 
     /// Set protocol version
     void setVersion(unsigned version);
 
     /// Checks the temp directory for log files which may have been left there.
     /// This could happen if QGC crashes without the temp log file being saved.
     /// Give the user an option to save these orphaned files.
     void checkForLostLogFiles();
 
     /// Enable/disable MAVLink decryption
     ///     @param enabled true to enable decryption
     void setDecryptionEnabled(bool enabled);
 
     /// Check if decryption is enabled
     ///     @return true if decryption is enabled
     bool isDecryptionEnabled() const;
 
     /// Set decryption key from hexadecimal string
     ///     @param keyHex Hexadecimal string representation of 32-byte key
     ///     @return true if key was valid and set successfully
     bool setDecryptionKey(const QString &keyHex);
 
     /// Get the crypto instance (for statistics, etc.)
     ///     @return Pointer to crypto instance, nullptr if not available
     MAVLinkCrypto *crypto() const { return _crypto; }
 
 signals:
     /// Heartbeat received on link
     void vehicleHeartbeatInfo(LinkInterface *link, int vehicleId, int componentId, int vehicleFirmwareType, int vehicleType);
 
     /// Message received and directly copied via signal
     void messageReceived(LinkInterface *link, const mavlink_message_t &message);
 
     void mavlinkMessageStatus(int sysid, uint64_t totalSent, uint64_t totalReceived, uint64_t totalLoss, float lossPercent);
 
 public slots:
     /// Receive bytes from a communication interface and constructs a MAVLink packet
     ///     @param link The interface to read from
     void receiveBytes(LinkInterface *link, const QByteArray &data);
 
     /// Log bytes sent from a communication interface and logs a MAVLink packet.
     /// It can handle multiple links in parallel, as each link has it's own buffer/parsing state machine.
     ///     @param link The interface to read from
     void logSentBytes(const LinkInterface *link, const QByteArray &data);
 
     /// Deletes any log files which are in the temp directory
     static void deleteTempLogFiles();
 
 private slots:
     void _vehicleCountChanged();
     void _loadDecryptionSettings();
 
 private:
     void _logData(LinkInterface *link, const mavlink_message_t &message);
     bool _closeLogFile();
     void _startLogging();
     void _stopLogging();
 
     void _forward(const mavlink_message_t &message);
     void _forwardSupport(const mavlink_message_t &message);
 
     void _updateCounters(uint8_t mavlinkChannel, const mavlink_message_t &message);
     bool _updateStatus(LinkInterface *link, const SharedLinkInterfacePtr linkPtr, uint8_t mavlinkChannel, const mavlink_message_t &message);
     void _updateVersion(LinkInterface *link, uint8_t mavlinkChannel);
 
     void _saveTelemetryLog(const QString &tempLogfile);
     bool _checkTelemetrySavePath();
     void _updateVehicleEncryptionStatus(uint8_t sysid, bool encrypted);
 
     // PQC Hybrid Key Exchange Protocol Handlers
     void _handleHybridKeyRequest(LinkInterface *link, const QByteArray &payload);
     void _handleHybridKeyExchange(LinkInterface *link, const QByteArray &payload);
     void _sendHybridKeyResponse(LinkInterface *link, uint32_t requestId, uint8_t targetSystem, uint8_t targetComponent);
     bool _isHybridKeyExchangeMessage(uint32_t msgId) const;
     
     // Helper to construct MAVLink v2 packet with custom CRC_EXTRA
     uint16_t _buildMavlinkV2Packet(uint8_t *buffer, uint32_t msgid, uint8_t crc_extra, 
                                     const QByteArray &payload, uint8_t targetSys, uint8_t targetComp);
     
     // Pre-process incoming data to handle custom messages with CRC_EXTRA=0
     bool _tryParseCustomMessage(LinkInterface *link, const QByteArray &data, int &bytesConsumed);
     uint16_t _calculateMavlinkCRC(const uint8_t *data, int len, uint8_t crc_extra);
 
     QGCTemporaryFile * const _tempLogFile = nullptr;
 
     bool _logSuspendError = false;  ///< true: Logging suspended due to error
     bool _logSuspendReplay = false; ///< true: Logging suspended due to replay
     bool _vehicleWasArmed = false;  ///< true: Vehicle was armed during log sequence
 
     uint8_t _lastIndex[256][256]{};                             ///< Store the last received sequence ID for each system/component pair
     QSet<QPair<uint8_t,uint8_t>> _firstMessageSeen;
     uint64_t _totalReceiveCounter[MAVLINK_COMM_NUM_BUFFERS]{};  ///< The total number of successfully received messages
     uint64_t _totalLossCounter[MAVLINK_COMM_NUM_BUFFERS]{};     ///< Total messages lost during transmission.
     float _runningLossPercent[MAVLINK_COMM_NUM_BUFFERS]{};      ///< Loss rate
 
     unsigned _currentVersion = 100;
     bool _initialized = false;
 
     MAVLinkCrypto *_crypto = nullptr;  ///< MAVLink crypto module
 
     static constexpr const char *_tempLogFileTemplate = "FlightDataXXXXXX"; ///< Template for temporary log file
     static constexpr const char *_logFileExtension = "mavlink";             ///< Extension for log files
 
     static constexpr uint8_t kMaxCompId = MAV_COMPONENT_ENUM_END - 1;
 
     // PQC Hybrid Key Exchange Message IDs (use high IDs to avoid conflicts)
     static constexpr uint32_t MAVLINK_MSG_ID_HYBRID_KEY_REQUEST = 12000;
     static constexpr uint32_t MAVLINK_MSG_ID_HYBRID_KEY_RESPONSE = 12001;
     static constexpr uint32_t MAVLINK_MSG_ID_HYBRID_KEY_EXCHANGE = 12002;
     
     // CRC_EXTRA bytes for custom PQC messages (must match drone implementation)
     // For custom messages without XML definition, use 0
     static constexpr uint8_t MAVLINK_MSG_ID_HYBRID_KEY_REQUEST_CRC = 0;
     static constexpr uint8_t MAVLINK_MSG_ID_HYBRID_KEY_RESPONSE_CRC = 0;
     static constexpr uint8_t MAVLINK_MSG_ID_HYBRID_KEY_EXCHANGE_CRC = 0;
 
     // Message payload sizes
     static constexpr size_t HYBRID_KEY_REQUEST_SIZE = 16;
     static constexpr size_t HYBRID_KEY_RESPONSE_HEADER_SIZE = 17;
     static constexpr size_t HYBRID_KEY_EXCHANGE_HEADER_SIZE = 17;
     
     // MAVLink v2 Extended for PQC
     // Standard MAVLink v2 max payload: 255 bytes
     // PQC extension for custom messages (12000-12002): 2048 bytes
     static constexpr uint16_t MAVLINK_MAX_PQC_PAYLOAD_LEN = 2048;
     static constexpr uint16_t MAVLINK_MAX_PQC_PACKET_LEN = MAVLINK_MAX_PQC_PAYLOAD_LEN + 12;  // +10 header +2 CRC
 };
 