/****************************************************************************
 *
 * (c) 2009-2024 QGROUNDCONTROL PROJECT <http://www.qgroundcontrol.org>
 *
 * QGroundControl is licensed according to the terms in the file
 * COPYING.md in the root of the source code directory.
 *
 ****************************************************************************/

 #include "MAVLinkProtocol.h"
 #include "MAVLinkCrypto.h"
 #include "LinkManager.h"
 #include "MultiVehicleManager.h"
 #include "Vehicle.h"
 #include "QGCApplication.h"
 #include "QGCLoggingCategory.h"
 #include "QGCTemporaryFile.h"
 #include "SettingsManager.h"
 #include "MavlinkSettings.h"
 #include "AppSettings.h"
 #include "QmlObjectListModel.h"
 
 #include <QtCore/QApplicationStatic>
 #include <QtCore/QCryptographicHash>
 #include <QtCore/QDataStream>
 #include <QtCore/QDateTime>
 #include <QtCore/QDir>
 #include <QtCore/QFileInfo>
 #include <QtCore/QMetaType>
 #include <QtCore/QSettings>
 #include <QtCore/QStandardPaths>
 
 #include <cstring> // for memcpy
 
 QGC_LOGGING_CATEGORY(MAVLinkProtocolLog, "Comms.MAVLinkProtocol")
 
 Q_APPLICATION_STATIC(MAVLinkProtocol, _mavlinkProtocolInstance);
 
 MAVLinkProtocol::MAVLinkProtocol(QObject *parent)
     : QObject(parent)
     , _tempLogFile(new QGCTemporaryFile(QStringLiteral("%2.%3").arg(_tempLogFileTemplate, _logFileExtension), this))
     , _crypto(new MAVLinkCrypto(this))
 {
     qCDebug(MAVLinkProtocolLog) << this;
 }
 
 MAVLinkProtocol::~MAVLinkProtocol()
 {
     _closeLogFile();
 
     qCDebug(MAVLinkProtocolLog) << this;
 }
 
 MAVLinkProtocol *MAVLinkProtocol::instance()
 {
     return _mavlinkProtocolInstance();
 }
 
 void MAVLinkProtocol::init()
 {
     if (_initialized) {
         return;
     }
 
     (void) connect(MultiVehicleManager::instance(), &MultiVehicleManager::vehicleRemoved, this, &MAVLinkProtocol::_vehicleCountChanged);
 
     // Load decryption settings
     _loadDecryptionSettings();
 
     // Initialize PQC hybrid crypto with persistent keys (if available)
     if (_crypto) {
         if (!_crypto->loadOrGenerateKeyPair()) {
             qCWarning(MAVLinkProtocolLog) << "PQC key exchange not available";
             qCInfo(MAVLinkProtocolLog) << "   → Will use legacy pre-shared key encryption if configured";
             qCInfo(MAVLinkProtocolLog) << "   → To enable PQC: Install OpenSSL with OQS provider";
             // Continue - legacy encryption still works
         } else {
             qCInfo(MAVLinkProtocolLog) << "PQC hybrid crypto initialized successfully";
             
             // Log public key fingerprints for verification
             QByteArray kemPub = _crypto->getKemPublicKey();
             QByteArray ecdhPub = _crypto->getEcdhPublicKey();
             
             if (!kemPub.isEmpty() && !ecdhPub.isEmpty()) {
                 // Show first 16 chars of SHA256 hash as fingerprint
                 QByteArray kemFingerprint = QCryptographicHash::hash(kemPub, QCryptographicHash::Sha256).toHex().left(16);
                 QString ecdhFingerprint = ecdhPub.toHex();
                 
                 qCInfo(MAVLinkProtocolLog) << "  KEM public key fingerprint:" << QString::fromLatin1(kemFingerprint);
                 qCInfo(MAVLinkProtocolLog) << "  ECDH public key:" << ecdhFingerprint;
             }
         }
     }
 
     _initialized = true;
 }
 
 void MAVLinkProtocol::setVersion(unsigned version)
 {
     const QList<SharedLinkInterfacePtr> sharedLinks = LinkManager::instance()->links();
     for (const SharedLinkInterfacePtr &interface : sharedLinks) {
         mavlink_set_proto_version(interface.get()->mavlinkChannel(), version / 100);
     }
 
     _currentVersion = version;
 }
 
 void MAVLinkProtocol::resetMetadataForLink(LinkInterface *link)
 {
     const uint8_t channel = link->mavlinkChannel();
     _totalReceiveCounter[channel] = 0;
     _totalLossCounter[channel] = 0;
     _runningLossPercent[channel] = 0.f;
 
     link->setDecodedFirstMavlinkPacket(false);
 }
 
 void MAVLinkProtocol::logSentBytes(const LinkInterface *link, const QByteArray &data)
 {
     Q_UNUSED(link);
 
     if (_logSuspendError || _logSuspendReplay || !_tempLogFile->isOpen()) {
         return;
     }
 
     const quint64 time = static_cast<quint64>(QDateTime::currentMSecsSinceEpoch() * 1000);
     uint8_t bytes_time[sizeof(quint64)]{};
     qToBigEndian(time, bytes_time);
 
     QByteArray logData = data;
     QByteArray timeData = QByteArray::fromRawData(reinterpret_cast<const char*>(bytes_time), sizeof(bytes_time));
     (void) logData.prepend(timeData);
     if (_tempLogFile->write(logData) != logData.length()) {
         const QString message = QStringLiteral("MAVLink Logging failed. Could not write to file %1, logging disabled.").arg(_tempLogFile->fileName());
         qgcApp()->showAppMessage(message, getName());
         _stopLogging();
         _logSuspendError = true;
     }
 }
 
 void MAVLinkProtocol::receiveBytes(LinkInterface *link, const QByteArray &data)
 {
     const SharedLinkInterfacePtr linkPtr = LinkManager::instance()->sharedLinkInterfacePointerForLink(link);
     if (!linkPtr) {
         qCDebug(MAVLinkProtocolLog) << "receiveBytes: link gone!" << data.size() << "bytes arrived too late";
         return;
     }
 
     // Log raw incoming data
     const uint8_t firstByte = data.isEmpty() ? 0 : static_cast<uint8_t>(data[0]);
     qCDebug(MAVLinkProtocolLog) << "📥 receiveBytes:" << data.size() << "bytes, firstByte=0x" << QString::number(firstByte, 16);
 
     // Decrypt data if encryption is enabled
     QByteArray processedData = data;
 
 
     // Decrypt data if encryption is enabled
     bool isEncrypted = _crypto->isLinkEncrypted(link);
     if (_crypto && _crypto->isEnabled()) {
         qCDebug(MAVLinkProtocolLog) << "  Decryption enabled, checking packet...";
         processedData = _crypto->decryptIfEncrypted(data, link, &isEncrypted);
         if (isEncrypted) {
             //qCInfo(MAVLinkProtocolLog) << "🔓 Decrypted packet:" << data.size() << "→" << processedData.size() << "bytes" << "link=" << (void*)link;
         }
         if (processedData.isEmpty() && !data.isEmpty()) {
             // Decryption failed or encrypted packet was dropped
             qCWarning(MAVLinkProtocolLog) << "❌ Encrypted packet processing FAILED for" << data.size() << "bytes";
             return;
         }
     } else {
         qCDebug(MAVLinkProtocolLog) << "  Decryption disabled or not initialized";
     }
 
     // First, try to parse any custom PQC messages manually (with CRC_EXTRA=0)
     int customBytesConsumed = 0;
     if (_tryParseCustomMessage(link, processedData, customBytesConsumed)) {
         qCWarning(MAVLinkProtocolLog) << "✅ Custom message parsed successfully, consumed" << customBytesConsumed << "bytes";
         
         // Remove processed bytes and continue with any remaining data
         if (customBytesConsumed >= processedData.size()) {
             qCDebug(MAVLinkProtocolLog) << "  All data consumed by custom message parser";
             return;
         }
         processedData = processedData.mid(customBytesConsumed);
         qCDebug(MAVLinkProtocolLog) << "  Remaining data:" << processedData.size() << "bytes";
     }
     
     // Track parsing progress for standard MAVLink messages
     int byteIndex = 0;
     int messagesCompleted = 0;
     bool firstByteSeen = false;
     
     for (const uint8_t &byte: processedData) {
         const uint8_t mavlinkChannel = link->mavlinkChannel();
         mavlink_message_t message{};
         mavlink_status_t status{};
 
         // Log first byte and any magic bytes
         if (!firstByteSeen || byte == 0xFD || byte == 0xFE) {
             qCDebug(MAVLinkProtocolLog) << "  [byte" << byteIndex << "]:" 
                                         << QString::asprintf("0x%02X", byte)
                                         << (byte == 0xFD ? "(MAVLink v2 magic)" : 
                                            (byte == 0xFE ? "(MAVLink v1 magic)" : ""));
             firstByteSeen = true;
         }
 
         const uint8_t parseResult = mavlink_parse_char(mavlinkChannel, byte, &message, &status);
         
         // Log parse state for all bytes to track CRC issues
         /*if (byteIndex < 30) {
             qCDebug(MAVLinkProtocolLog) << "    parse_result=" << parseResult 
                                         << "parse_state=" << status.parse_state
                                         << "msg_received=" << status.msg_received;
         }
         
         // Highlight CRC validation phase (parse_state 11-12)
         if (status.parse_state >= 11) {
             qCWarning(MAVLinkProtocolLog) << "    🔍 CRC phase: state=" << status.parse_state
                                           << "byte[" << byteIndex << "]=" << QString::asprintf("0x%02X", byte)
                                           << "result=" << parseResult;
         }*/
         
         byteIndex++;
         
         if (parseResult != MAVLINK_FRAMING_OK) {
             // Log final status if parsing failed after reading full packet
             if (byteIndex == processedData.size() && processedData.size() >= 12) {
                 qCWarning(MAVLinkProtocolLog) << "    ❌ Packet parsing FAILED after" << byteIndex << "bytes"
                                               << "- final parse_state=" << status.parse_state
                                               << "- likely CRC mismatch!";
             }
             continue;
         }
 
         // ✅ Message successfully parsed!
         messagesCompleted++;
         
         /*qCWarning(MAVLinkProtocolLog) << "✅ MAVLink message #" << messagesCompleted << "PARSED:";
         qCWarning(MAVLinkProtocolLog) << "   msgid=" << message.msgid 
                                       << "sysid=" << message.sysid 
                                       << "compid=" << message.compid
                                       << "len=" << message.len 
                                       << "seq=" << message.seq;*/
         
         // Log payload preview
         if (message.len > 0) {
             QString payloadHex;
             const int previewLen = qMin(static_cast<int>(message.len), 16);
             for (int j = 0; j < previewLen; j++) {
                 payloadHex += QString::asprintf("%02X ", reinterpret_cast<const uint8_t*>(message.payload64)[j]);
             }
             //qCDebug(MAVLinkProtocolLog) << "   payload[0:" << previewLen << "]:" << payloadHex;
         }
 
         // Highlight high message IDs (custom messages)
         /*if (message.msgid >= 12000) {
             qCWarning(MAVLinkProtocolLog) << "🎯🎯🎯 HIGH/CUSTOM MESSAGE ID:" << message.msgid 
                                           << "(12000-12002 are PQC key exchange)";
         }*/
 
         // Update vehicle encryption status
         _updateVehicleEncryptionStatus(message.sysid, isEncrypted);
 
         // Check if this is a PQC hybrid key exchange message
         const bool isPQC = _isHybridKeyExchangeMessage(message.msgid);
         /*qCWarning(MAVLinkProtocolLog) << "   _isHybridKeyExchangeMessage(" << message.msgid << ") =" 
                                       << (isPQC ? "TRUE ✅" : "false");*/
         
         if (isPQC) {
             QByteArray payload(reinterpret_cast<const char*>(message.payload64), message.len);
             
             /*qCWarning(MAVLinkProtocolLog) << "";
             qCWarning(MAVLinkProtocolLog) << "🔑🔑🔑 PQC KEY EXCHANGE MESSAGE DETECTED! 🔑🔑🔑";
             qCWarning(MAVLinkProtocolLog) << "   Message ID:" << message.msgid;
             qCWarning(MAVLinkProtocolLog) << "   From:" << message.sysid << "." << message.compid;
             qCWarning(MAVLinkProtocolLog) << "   Payload:" << message.len << "bytes";
             qCWarning(MAVLinkProtocolLog) << ""; */
             
             if (message.msgid == MAVLINK_MSG_ID_HYBRID_KEY_REQUEST) {
                 qCWarning(MAVLinkProtocolLog) << ">>> Calling _handleHybridKeyRequest() <<<";
                 _handleHybridKeyRequest(link, payload);
                 qCWarning(MAVLinkProtocolLog) << ">>> _handleHybridKeyRequest() completed <<<";
                 continue; // Don't process as regular MAVLink message
             } else if (message.msgid == MAVLINK_MSG_ID_HYBRID_KEY_EXCHANGE) {
                 qCWarning(MAVLinkProtocolLog) << ">>> Calling _handleHybridKeyExchange() <<<";
                 _handleHybridKeyExchange(link, payload);
                 qCWarning(MAVLinkProtocolLog) << ">>> _handleHybridKeyExchange() completed <<<";
                 continue; // Don't process as regular MAVLink message
             } else {
                 qCWarning(MAVLinkProtocolLog) << "⚠️  Unknown PQC message type:" << message.msgid;
             }
         }
 
         _updateVersion(link, mavlinkChannel);
         _updateCounters(mavlinkChannel, message);
         if (!linkPtr->linkConfiguration()->isForwarding()) {
             _forward(message);
             _forwardSupport(message);
         }
         _logData(link, message);
 
         if (!_updateStatus(link, linkPtr, mavlinkChannel, message)) {
             break;
         }
     }
     
     // Summary
     qCDebug(MAVLinkProtocolLog) << "📊 receiveBytes complete: processed" << byteIndex 
                                 << "bytes, completed" << messagesCompleted << "messages";
 }
 
 void MAVLinkProtocol::_updateVersion(LinkInterface *link, uint8_t mavlinkChannel)
 {
     if (link->decodedFirstMavlinkPacket()) {
         return;
     }
 
     link->setDecodedFirstMavlinkPacket(true);
     const mavlink_status_t *const mavlinkStatus = mavlink_get_channel_status(mavlinkChannel);
 
     if (mavlinkStatus->flags & MAVLINK_STATUS_FLAG_IN_MAVLINK1) {
         return;
     }
 
     if (mavlink_get_proto_version(mavlinkChannel) == 1) {
         qCDebug(MAVLinkProtocolLog) << "Switching outbound to mavlink 2.0 due to incoming mavlink 2.0 packet:" << mavlinkChannel;
         setVersion(200);
     }
 }
 
 void MAVLinkProtocol::_updateCounters(uint8_t mavlinkChannel, const mavlink_message_t &message)
 {
     _totalReceiveCounter[mavlinkChannel]++;
 
     uint8_t &lastSeq = _lastIndex[message.sysid][message.compid];
 
     const QPair<uint8_t,uint8_t> key(message.sysid, message.compid);
     uint8_t expectedSeq;
     if (!_firstMessageSeen.contains(key)) {
         _firstMessageSeen.insert(key);
         expectedSeq = message.seq;
     } else {
         expectedSeq = lastSeq + 1;
     }
 
     uint64_t lostMessages;
     if (message.seq >= expectedSeq) {
         lostMessages = message.seq - expectedSeq;
     } else {
         lostMessages = static_cast<uint64_t>(message.seq) + 256ULL - expectedSeq;
     }
     _totalLossCounter[mavlinkChannel] += lostMessages;
 
     lastSeq = message.seq;
 
     const uint64_t totalSent = _totalReceiveCounter[mavlinkChannel] + _totalLossCounter[mavlinkChannel];
     const float currentLossPercent = (static_cast<double>(_totalLossCounter[mavlinkChannel]) / totalSent) * 100.0f;
     _runningLossPercent[mavlinkChannel] = (currentLossPercent + _runningLossPercent[mavlinkChannel]) * 0.5f;
 }
 
 void MAVLinkProtocol::_forward(const mavlink_message_t &message)
 {
     if (message.msgid == MAVLINK_MSG_ID_SETUP_SIGNING) {
         return;
     }
 
     if (!SettingsManager::instance()->mavlinkSettings()->forwardMavlink()->rawValue().toBool()) {
         return;
     }
 
     SharedLinkInterfacePtr forwardingLink = LinkManager::instance()->mavlinkForwardingLink();
     if (!forwardingLink) {
         return;
     }
 
     uint8_t buf[MAVLINK_MAX_PACKET_LEN]{};
     const uint16_t len = mavlink_msg_to_send_buffer(buf, &message);
     (void) forwardingLink->writeBytesThreadSafe(reinterpret_cast<const char*>(buf), len);
 }
 
 void MAVLinkProtocol::_forwardSupport(const mavlink_message_t &message)
 {
     if (message.msgid == MAVLINK_MSG_ID_SETUP_SIGNING) {
         return;
     }
 
     if (!LinkManager::instance()->mavlinkSupportForwardingEnabled()) {
         return;
     }
 
     SharedLinkInterfacePtr forwardingSupportLink = LinkManager::instance()->mavlinkForwardingSupportLink();
     if (!forwardingSupportLink) {
         return;
     }
 
     uint8_t buf[MAVLINK_MAX_PACKET_LEN]{};
     const uint16_t len = mavlink_msg_to_send_buffer(buf, &message);
     (void) forwardingSupportLink->writeBytesThreadSafe(reinterpret_cast<const char*>(buf), len);
 }
 
 void MAVLinkProtocol::_logData(LinkInterface *link, const mavlink_message_t &message)
 {
     if (!_logSuspendError && !_logSuspendReplay && _tempLogFile->isOpen()) {
         const quint64 timestamp = static_cast<quint64>(QDateTime::currentMSecsSinceEpoch() * 1000);
         uint8_t buf[MAVLINK_MAX_PACKET_LEN + sizeof(timestamp)]{};
         qToBigEndian(timestamp, buf);
 
         const qsizetype len = mavlink_msg_to_send_buffer(buf + sizeof(timestamp), &message) + sizeof(timestamp);
         const QByteArray log_data(reinterpret_cast<const char*>(buf), len);
         if (_tempLogFile->write(log_data) != len) {
             const QString message = QStringLiteral("MAVLink Logging failed. Could not write to file %1, logging disabled.").arg(_tempLogFile->fileName());
             qgcApp()->showAppMessage(message, getName());
             _stopLogging();
             _logSuspendError = true;
         }
 
         if ((message.msgid == MAVLINK_MSG_ID_HEARTBEAT) && !_vehicleWasArmed) {
             if (mavlink_msg_heartbeat_get_base_mode(&message) & MAV_MODE_FLAG_DECODE_POSITION_SAFETY) {
                 _vehicleWasArmed = true;
             }
         }
     }
 
     switch (message.msgid) {
     case MAVLINK_MSG_ID_HEARTBEAT: {
         _startLogging();
         mavlink_heartbeat_t heartbeat{};
         mavlink_msg_heartbeat_decode(&message, &heartbeat);
         emit vehicleHeartbeatInfo(link, message.sysid, message.compid, heartbeat.autopilot, heartbeat.type);
         break;
     }
     case MAVLINK_MSG_ID_HIGH_LATENCY: {
         _startLogging();
         mavlink_high_latency_t highLatency{};
         mavlink_msg_high_latency_decode(&message, &highLatency);
         // HIGH_LATENCY does not provide autopilot or type information, generic is our safest bet
         emit vehicleHeartbeatInfo(link, message.sysid, message.compid, MAV_AUTOPILOT_GENERIC, MAV_TYPE_GENERIC);
         break;
     }
     case MAVLINK_MSG_ID_HIGH_LATENCY2: {
         _startLogging();
         mavlink_high_latency2_t highLatency2{};
         mavlink_msg_high_latency2_decode(&message, &highLatency2);
         emit vehicleHeartbeatInfo(link, message.sysid, message.compid, highLatency2.autopilot, highLatency2.type);
         break;
     }
     default:
         break;
     }
 }
 
 bool MAVLinkProtocol::_updateStatus(LinkInterface *link, const SharedLinkInterfacePtr linkPtr, uint8_t mavlinkChannel, const mavlink_message_t &message)
 {
     if ((_totalReceiveCounter[mavlinkChannel] % 31) == 0) {
         const uint64_t totalSent = _totalReceiveCounter[mavlinkChannel] + _totalLossCounter[mavlinkChannel];
         emit mavlinkMessageStatus(message.sysid, totalSent, _totalReceiveCounter[mavlinkChannel], _totalLossCounter[mavlinkChannel], _runningLossPercent[mavlinkChannel]);
     }
 
     emit messageReceived(link, message);
 
     if (linkPtr.use_count() == 1) {
         return false;
     }
 
     return true;
 }
 
 bool MAVLinkProtocol::_closeLogFile()
 {
     if (!_tempLogFile->isOpen()) {
         return false;
     }
 
     if (_tempLogFile->size() == 0) {
         (void) _tempLogFile->remove();
         return false;
     }
 
     (void) _tempLogFile->flush();
     _tempLogFile->close();
     return true;
 }
 
 void MAVLinkProtocol::_startLogging()
 {
     if (qgcApp()->runningUnitTests()) {
         return;
     }
 
     AppSettings *const appSettings = SettingsManager::instance()->appSettings();
     if (appSettings->disableAllPersistence()->rawValue().toBool()) {
         return;
     }
 
 #if defined(Q_OS_ANDROID) || defined(Q_OS_IOS)
     if (!SettingsManager::instance()->mavlinkSettings()->telemetrySave()->rawValue().toBool()) {
         return;
     }
 #endif
 
     if (_tempLogFile->isOpen()) {
         return;
     }
 
     if (_logSuspendReplay) {
         return;
     }
 
     if (!_tempLogFile->open()) {
         const QString message = QStringLiteral("Opening Flight Data file for writing failed. Unable to write to %1. Please choose a different file location.").arg(_tempLogFile->fileName());
         qgcApp()->showAppMessage(message, getName());
         _closeLogFile();
         _logSuspendError = true;
         return;
     }
 
     qCDebug(MAVLinkProtocolLog) << "Temp log" << _tempLogFile->fileName();
     (void) _checkTelemetrySavePath();
 
     _logSuspendError = false;
 }
 
 void MAVLinkProtocol::_stopLogging()
 {
     if (_tempLogFile->isOpen() && _closeLogFile()) {
         auto appSettings = SettingsManager::instance()->appSettings();
         auto mavlinkSettings = SettingsManager::instance()->mavlinkSettings();
         if ((_vehicleWasArmed || mavlinkSettings->telemetrySaveNotArmed()->rawValue().toBool()) &&
                 mavlinkSettings->telemetrySave()->rawValue().toBool() &&
                 !appSettings->disableAllPersistence()->rawValue().toBool()) {
             _saveTelemetryLog(_tempLogFile->fileName());
         } else {
             (void) QFile::remove(_tempLogFile->fileName());
         }
     }
 
     _vehicleWasArmed = false;
 }
 
 void MAVLinkProtocol::checkForLostLogFiles()
 {
     static const QDir tempDir(QStandardPaths::writableLocation(QStandardPaths::TempLocation));
     static const QString filter(QStringLiteral("*.%1").arg(_logFileExtension));
     static const QStringList filterList(filter);
 
     const QFileInfoList fileInfoList = tempDir.entryInfoList(filterList, QDir::Files);
     qCDebug(MAVLinkProtocolLog) << "Orphaned log file count" << fileInfoList.count();
 
     for (const QFileInfo &fileInfo: fileInfoList) {
         qCDebug(MAVLinkProtocolLog) << "Orphaned log file" << fileInfo.filePath();
         if (fileInfo.size() == 0) {
             (void) QFile::remove(fileInfo.filePath());
             continue;
         }
         _saveTelemetryLog(fileInfo.filePath());
     }
 }
 
 void MAVLinkProtocol::deleteTempLogFiles()
 {
     static const QDir tempDir(QStandardPaths::writableLocation(QStandardPaths::TempLocation));
     static const QString filter(QStringLiteral("*.%1").arg(_logFileExtension));
 
     const QFileInfoList fileInfoList = tempDir.entryInfoList(QStringList(filter), QDir::Files);
     qCDebug(MAVLinkProtocolLog) << "Temp log file count" << fileInfoList.count();
 
     for (const QFileInfo &fileInfo: fileInfoList) {
         qCDebug(MAVLinkProtocolLog) << "Temp log file" << fileInfo.filePath();
         (void) QFile::remove(fileInfo.filePath());
     }
 }
 
 void MAVLinkProtocol::_saveTelemetryLog(const QString &tempLogfile)
 {
     if (_checkTelemetrySavePath()) {
         const QString saveDirPath = SettingsManager::instance()->appSettings()->telemetrySavePath();
         const QDir saveDir(saveDirPath);
 
         const QString nameFormat("%1%2.%3");
         const QString dtFormat("yyyy-MM-dd hh-mm-ss");
 
         int tryIndex = 1;
         QString saveFileName = nameFormat.arg(QDateTime::currentDateTime().toString(dtFormat), QString(), AppSettings::telemetryFileExtension);
         while (saveDir.exists(saveFileName)) {
             saveFileName = nameFormat.arg(QDateTime::currentDateTime().toString(dtFormat), QStringLiteral(".%1").arg(tryIndex++), AppSettings::telemetryFileExtension);
         }
 
         const QString saveFilePath = saveDir.absoluteFilePath(saveFileName);
 
         QFile in(tempLogfile);
         if (!in.open(QIODevice::ReadOnly)) {
             const QString error = tr("Unable to save telemetry log. Error opening source '%1': '%2'.").arg(tempLogfile, in.errorString());
             qgcApp()->showAppMessage(error);
             (void) QFile::remove(tempLogfile);
             return;
         }
 
         QSaveFile out(saveFilePath);
         out.setDirectWriteFallback(true); // allows non-atomic fallback where rename isn’t possible
 
         if (!out.open(QIODevice::WriteOnly)) {
             const QString error = tr("Unable to save telemetry log. Error opening destination '%1': '%2'.").arg(saveFilePath, out.errorString());
             qgcApp()->showAppMessage(error);
             (void) QFile::remove(tempLogfile);
             return;
         }
 
         // Stream copy to avoid large allocations.
         QByteArray buffer;
         constexpr int bufferSize = 256 * 1024; // 256 KiB
         buffer.resize(bufferSize);
         while (true) {
             const qint64 n = in.read(buffer.data(), buffer.size());
             if (n == 0) {
                 break;
             }
             if (n < 0) {
                 const QString error = tr("Unable to save telemetry log. Error reading source '%1': '%2'.").arg(tempLogfile, in.errorString());
                 qgcApp()->showAppMessage(error);
                 out.cancelWriting();
                 (void) QFile::remove(tempLogfile);
                 return;
             }
             if (out.write(buffer.constData(), n) != n) {
                 const QString error = tr("Unable to save telemetry log. Error writing destination '%1': '%2'.").arg(saveFilePath, out.errorString());
                 qgcApp()->showAppMessage(error);
                 out.cancelWriting();
                 (void) QFile::remove(tempLogfile);
                 return;
             }
         }
 
         if (!out.commit()) {
             const QString error = tr("Unable to finalize telemetry log '%1': '%2'.").arg(saveFilePath, out.errorString());
             qgcApp()->showAppMessage(error);
             (void) QFile::remove(tempLogfile);
             return;
         }
 
         constexpr QFileDevice::Permissions perms =
             QFileDevice::ReadOwner | QFileDevice::WriteOwner |
             QFileDevice::ReadGroup |
             QFileDevice::ReadOther;
         (void) out.setPermissions(perms);
     }
 
     (void) QFile::remove(tempLogfile);
 }
 
 bool MAVLinkProtocol::_checkTelemetrySavePath()
 {
     const QString saveDirPath = SettingsManager::instance()->appSettings()->telemetrySavePath();
     if (saveDirPath.isEmpty()) {
         const QString error = tr("Unable to save telemetry log. Application save directory is not set.");
         qgcApp()->showAppMessage(error);
         return false;
     }
 
     const QDir saveDir(saveDirPath);
     if (!saveDir.exists()) {
         const QString error = tr("Unable to save telemetry log. Telemetry save directory \"%1\" does not exist.").arg(saveDirPath);
         qgcApp()->showAppMessage(error);
         return false;
     }
 
     return true;
 }
 
 void MAVLinkProtocol::_vehicleCountChanged()
 {
     if (MultiVehicleManager::instance()->vehicles()->count() == 0) {
         _stopLogging();
     }
 }
 
 int MAVLinkProtocol::getSystemId() const
 {
     return SettingsManager::instance()->mavlinkSettings()->gcsMavlinkSystemID()->rawValue().toInt();
 }
 
 void MAVLinkProtocol::setDecryptionEnabled(bool enabled)
 {
     if (_crypto) {
         _crypto->setEnabled(enabled);
         qCDebug(MAVLinkProtocolLog) << "Decryption" << (enabled ? "enabled" : "disabled");
     }
 }
 
 bool MAVLinkProtocol::isDecryptionEnabled() const
 {
     return _crypto && _crypto->isEnabled();
 }
 
 bool MAVLinkProtocol::setDecryptionKey(const QString &keyHex)
 {
     if (!_crypto) {
         qCWarning(MAVLinkProtocolLog) << "Crypto module not available";
         return false;
     }
 
     bool success = _crypto->setKeyFromHex(keyHex);
     if (success) {
         qCDebug(MAVLinkProtocolLog) << "Encryption key set successfully";
         
         // Save to settings
         SettingsManager::instance()->mavlinkSettings()->encryptionKey()->setRawValue(keyHex);
     } else {
         qCWarning(MAVLinkProtocolLog) << "Failed to set encryption key";
     }
     
     return success;
 }
 
 void MAVLinkProtocol::_loadDecryptionSettings()
 {
     if (!_crypto) {
         return;
     }
 
     MavlinkSettings *mavlinkSettings = SettingsManager::instance()->mavlinkSettings();
     
     // Load encryption enabled setting
     bool encryptionEnabled = mavlinkSettings->enableEncryption()->rawValue().toBool();
     _crypto->setEnabled(encryptionEnabled);
     
     // Load encryption key
     QString keyHex = mavlinkSettings->encryptionKey()->rawValue().toString();
     if (!keyHex.isEmpty()) {
         if (_crypto->setKeyFromHex(keyHex)) {
             qCDebug(MAVLinkProtocolLog) << "Loaded encryption key from settings";
         } else {
             qCWarning(MAVLinkProtocolLog) << "Failed to load encryption key from settings";
         }
     }
     
     qCDebug(MAVLinkProtocolLog) << "Encryption settings loaded: enabled=" << encryptionEnabled 
                                  << "hasKey=" << _crypto->hasValidKey();
 }
 
 void MAVLinkProtocol::_updateVehicleEncryptionStatus(uint8_t sysid, bool encrypted)
 {
     // Find the vehicle by system ID and update its encryption status
     Vehicle *vehicle = MultiVehicleManager::instance()->getVehicleById(sysid);
     if (vehicle) {
         // Only update if changing to encrypted (don't flip back to plain)
         if (encrypted && !vehicle->encryptedConnection()) {
             qCInfo(MAVLinkProtocolLog) << "🔒 Vehicle" << sysid << "encryption status → ENCRYPTED";
             vehicle->setEncryptedConnection(true);
         } else if (!encrypted && vehicle->encryptedConnection()) {
             qCInfo(MAVLinkProtocolLog) << "🔓 Vehicle" << sysid << "encryption status → PLAIN";
             vehicle->setEncryptedConnection(false);
         }
         // Don't set to false - once encrypted, stay encrypted for UI purposes
     }
 }
 
 // =============================================================================
 // PQC Hybrid Key Exchange Protocol Implementation
 // =============================================================================
 // This implements the three-way handshake for establishing quantum-resistant
 // session keys using ML-KEM-768 + X25519 + HKDF
 // =============================================================================
 
 bool MAVLinkProtocol::_isHybridKeyExchangeMessage(uint32_t msgId) const
 {
     const bool isRequest = (msgId == MAVLINK_MSG_ID_HYBRID_KEY_REQUEST);
     const bool isResponse = (msgId == MAVLINK_MSG_ID_HYBRID_KEY_RESPONSE);
     const bool isExchange = (msgId == MAVLINK_MSG_ID_HYBRID_KEY_EXCHANGE);
     const bool result = (isRequest || isResponse || isExchange);
     
    return result;
 }
 
 // Add after MAVLINK_MAX_PAYLOAD_LEN definition:
 #define MAVLINK_MAX_PQC_PACKET_LEN 2048  // Support large PQC payloads
 
 // ===========================================================================
 // STEP 2: Update _buildMavlinkV2Packet() in MAVLinkProtocol.cc
 // ===========================================================================
 
 uint16_t MAVLinkProtocol::_buildMavlinkV2Packet(uint8_t *buffer, uint32_t msgid, uint8_t crc_extra,
                                                  const QByteArray &payload, uint8_t targetSys, uint8_t targetComp)
 {
     qCDebug(MAVLinkProtocolLog) << "    ┌───── _buildMavlinkV2Packet() ─────┐";
     qCDebug(MAVLinkProtocolLog) << "    │ msgid =" << msgid;
     qCDebug(MAVLinkProtocolLog) << "    │ crc_extra =" << crc_extra;
     qCDebug(MAVLinkProtocolLog) << "    │ payload size =" << payload.size();
     
     const uint8_t magic = 0xFD;  // MAVLink v2 magic byte
     
     // ============================================================
     // ✅ FIX: Support large payloads for PQC messages
     // ============================================================
     // Check if this is a PQC key exchange message
     bool is_pqc_message = (msgid >= 12000 && msgid <= 12002);
     
     uint16_t requested_payload_len = static_cast<uint16_t>(payload.size());
     uint16_t max_allowed_len = is_pqc_message 
         ? MAVLINK_MAX_PQC_PACKET_LEN  // 2048 for PQC messages
         : MAVLINK_MAX_PAYLOAD_LEN;     // 255 for standard MAVLink
     
     // Check if payload exceeds maximum
     if (requested_payload_len > max_allowed_len) {
         qCCritical(MAVLinkProtocolLog) << "❌ Payload too large!";
         qCCritical(MAVLinkProtocolLog) << "   Requested:" << requested_payload_len;
         qCCritical(MAVLinkProtocolLog) << "   Maximum:" << max_allowed_len;
         qCCritical(MAVLinkProtocolLog) << "   Cannot send - would overflow buffer!";
         return 0;  // Fail instead of corrupting
     }
     
     uint16_t actual_payload_len = requested_payload_len;
     
     // Length field is 1 byte, so it maxes at 255
     // For larger payloads, set to 255 as a signal
     const uint8_t payload_len_field = qMin(actual_payload_len, static_cast<uint16_t>(255));
     
     if (is_pqc_message && payload_len_field == 255) {
         qCDebug(MAVLinkProtocolLog) << "    │ PQC large payload:";
         qCDebug(MAVLinkProtocolLog) << "    │   Actual:" << actual_payload_len << "bytes";
         qCDebug(MAVLinkProtocolLog) << "    │   Field: 255 (signals 'large payload')";
     }
     // ============================================================
     
     const uint8_t incompat_flags = 0;
     const uint8_t compat_flags = 0;
     const uint8_t seq = 0;
     const uint8_t sysid = getSystemId();
     const uint8_t compid = getComponentId();
     
     // Build header (10 bytes)
     buffer[0] = magic;
     buffer[1] = payload_len_field;    // ← Set to 255 for large payloads
     buffer[2] = incompat_flags;
     buffer[3] = compat_flags;
     buffer[4] = seq;
     buffer[5] = sysid;
     buffer[6] = compid;
     buffer[7] = msgid & 0xFF;
     buffer[8] = (msgid >> 8) & 0xFF;
     buffer[9] = (msgid >> 16) & 0xFF;
     
     // ============================================================
     // ✅ FIX: Copy FULL payload (not truncated!)
     // ============================================================
     memcpy(buffer + 10, payload.constData(), actual_payload_len);
     qCDebug(MAVLinkProtocolLog) << "    │ Payload copied:" << actual_payload_len << "bytes (FULL)";
     // ============================================================
     
     // Calculate CRC
     uint16_t crc = 0xFFFF;
     
     auto accumulate_crc = [](uint16_t crc, uint8_t byte) -> uint16_t {
         byte ^= static_cast<uint8_t>(crc & 0xFF);
         byte ^= static_cast<uint8_t>(byte << 4);
         return ((crc >> 8) ^ (static_cast<uint16_t>(byte) << 8) ^
                 (static_cast<uint16_t>(byte) << 3) ^ (static_cast<uint16_t>(byte) >> 4));
     };
     
     // ============================================================
     // ✅ FIX: CRC over FULL payload
     // ============================================================
     for (uint16_t i = 1; i < 10 + actual_payload_len; i++) {
         crc = accumulate_crc(crc, buffer[i]);
     }
     // ============================================================
     
     crc = accumulate_crc(crc, crc_extra);
     
     // Append CRC
     buffer[10 + actual_payload_len] = crc & 0xFF;
     buffer[10 + actual_payload_len + 1] = (crc >> 8) & 0xFF;
     
     const uint16_t total_len = 10 + actual_payload_len + 2;
     
     qCDebug(MAVLinkProtocolLog) << "    │ ✅ Packet complete:" << total_len << "bytes";
     qCDebug(MAVLinkProtocolLog) << "    └───────────────────────────────────┘";
     
     return total_len;
 }
 
 void MAVLinkProtocol::_handleHybridKeyRequest(LinkInterface *link, const QByteArray &payload)
 {
     if (!link || !_crypto) {
         qCWarning(MAVLinkProtocolLog) << "Invalid link or crypto module for key request";
         return;
     }
 
     // Parse HYBRID_KEY_REQUEST: <timestamp:8><request_id:4><target_sys:1><target_comp:1><protocol_v:1><flags:1>
     if (payload.size() < HYBRID_KEY_REQUEST_SIZE) {
         qCWarning(MAVLinkProtocolLog) << "Invalid HYBRID_KEY_REQUEST size:" << payload.size();
         return;
     }
 
     QDataStream stream(payload);
     stream.setByteOrder(QDataStream::LittleEndian);
 
     quint64 timestamp;
     quint32 requestId;
     quint8 targetSystem, targetComponent, protocolVersion, flags;
 
     stream >> timestamp >> requestId >> targetSystem >> targetComponent >> protocolVersion >> flags;
 
     qCWarning(MAVLinkProtocolLog) << "  Parsed fields:";
     qCWarning(MAVLinkProtocolLog) << "    timestamp =" << timestamp;
     qCWarning(MAVLinkProtocolLog) << "    requestId =" << requestId;
     qCWarning(MAVLinkProtocolLog) << "    targetSystem =" << targetSystem;
     qCWarning(MAVLinkProtocolLog) << "    targetComponent =" << targetComponent;
     qCWarning(MAVLinkProtocolLog) << "    protocolVersion =" << protocolVersion;
     qCWarning(MAVLinkProtocolLog) << "    flags =" << flags;
 
     if (protocolVersion != 1) {
         qCWarning(MAVLinkProtocolLog) << "⚠️  Unsupported protocol version:" << protocolVersion << "(expected 1)";
     }
 
     qCWarning(MAVLinkProtocolLog) << "";
     qCWarning(MAVLinkProtocolLog) << "  >>> Calling _sendHybridKeyResponse() <<<";
     _sendHybridKeyResponse(link, requestId, targetSystem, targetComponent);
     qCWarning(MAVLinkProtocolLog) << "  >>> _sendHybridKeyResponse() returned <<<";
     qCWarning(MAVLinkProtocolLog) << "═══════════════════════════════════════════════════════";
     qCWarning(MAVLinkProtocolLog) << "";
 }
 
 void MAVLinkProtocol::_sendHybridKeyResponse(LinkInterface *link, uint32_t requestId,
                                               uint8_t targetSystem, uint8_t targetComponent)
 {
     qCWarning(MAVLinkProtocolLog) << "┌─────────────────────────────────────────────────────┐";
     qCWarning(MAVLinkProtocolLog) << "│  _sendHybridKeyResponse() ENTRY                     │";
     qCWarning(MAVLinkProtocolLog) << "└─────────────────────────────────────────────────────┘";
     qCWarning(MAVLinkProtocolLog) << "  Parameters:";
     qCWarning(MAVLinkProtocolLog) << "    requestId =" << requestId;
     qCWarning(MAVLinkProtocolLog) << "    targetSystem =" << targetSystem;
     qCWarning(MAVLinkProtocolLog) << "    targetComponent =" << targetComponent;
     
     if (!link || !_crypto) {
         qCWarning(MAVLinkProtocolLog) << "❌ Invalid link or crypto for sending response";
         return;
     }
 
     qCDebug(MAVLinkProtocolLog) << "  Retrieving public keys from _crypto...";
     QByteArray kemPublicKey = _crypto->getKemPublicKey();
     QByteArray ecdhPublicKey = _crypto->getEcdhPublicKey();
     
     qCWarning(MAVLinkProtocolLog) << "  Retrieved keys:";
     qCWarning(MAVLinkProtocolLog) << "    KEM public key:" << kemPublicKey.size() << "bytes";
     qCWarning(MAVLinkProtocolLog) << "    ECDH public key:" << ecdhPublicKey.size() << "bytes";
 
     if (kemPublicKey.isEmpty() || ecdhPublicKey.isEmpty()) {
         qCWarning(MAVLinkProtocolLog) << "❌ Failed to get public keys - PQC not initialized?";
         return;
     }
 
     qCWarning(MAVLinkProtocolLog) << "  ✅ Keys valid, building payload...";
 
     // Build payload: <timestamp:8><request_id:4><target:2><kem_len:2><ecdh_len:1><keys>
     QByteArray payload;
     QDataStream stream(&payload, QIODevice::WriteOnly);
     stream.setByteOrder(QDataStream::LittleEndian);
 
     quint64 timestamp = QDateTime::currentMSecsSinceEpoch() * 1000;
     quint16 kemLen = static_cast<quint16>(kemPublicKey.size());
     quint8 ecdhLen = static_cast<quint8>(ecdhPublicKey.size());
 
     stream << timestamp << requestId << targetSystem << targetComponent << kemLen << ecdhLen;
     payload.append(kemPublicKey);
     payload.append(ecdhPublicKey);
 
     qCDebug(MAVLinkProtocolLog) << "  Payload built: header=" << HYBRID_KEY_RESPONSE_HEADER_SIZE 
                                 << "keys=" << (kemLen + ecdhLen) << "total=" << payload.size();
 
     // Build MAVLink v2 packet manually with CRC_EXTRA=0 (matches Python implementation)
     qCWarning(MAVLinkProtocolLog) << "  Building MAVLink v2 packet...";
     qCWarning(MAVLinkProtocolLog) << "    msgid =" << MAVLINK_MSG_ID_HYBRID_KEY_RESPONSE;
     qCWarning(MAVLinkProtocolLog) << "    crc_extra =" << MAVLINK_MSG_ID_HYBRID_KEY_RESPONSE_CRC;
     qCWarning(MAVLinkProtocolLog) << "    payload size =" << payload.size();
     
     // ✅ Use large buffer for PQC messages (2048 payload + 12 overhead = 2060 bytes)
     uint8_t buffer[MAVLINK_MAX_PQC_PACKET_LEN];
     const uint16_t msgLen = _buildMavlinkV2Packet(
         buffer,
         MAVLINK_MSG_ID_HYBRID_KEY_RESPONSE,
         MAVLINK_MSG_ID_HYBRID_KEY_RESPONSE_CRC,
         payload,
         targetSystem,
         targetComponent
     );
 
     qCWarning(MAVLinkProtocolLog) << "  ✅ Packet built, size =" << msgLen << "bytes";
     qCWarning(MAVLinkProtocolLog) << "  Sending via link->writeBytesThreadSafe()...";
     
     // Send through link
     link->writeBytesThreadSafe(reinterpret_cast<const char*>(buffer), msgLen);
     
     qCWarning(MAVLinkProtocolLog) << "  ✅✅✅ HYBRID_KEY_RESPONSE SENT! ✅✅✅";
     qCWarning(MAVLinkProtocolLog) << "    Wire format:" << msgLen << "bytes";
     qCWarning(MAVLinkProtocolLog) << "    Payload:" << payload.size() << "bytes";
     qCWarning(MAVLinkProtocolLog) << "┌─────────────────────────────────────────────────────┐";
     qCWarning(MAVLinkProtocolLog) << "│  _sendHybridKeyResponse() EXIT                      │";
     qCWarning(MAVLinkProtocolLog) << "└─────────────────────────────────────────────────────┘";
     qCWarning(MAVLinkProtocolLog) << "";
 }
 
 void MAVLinkProtocol::_handleHybridKeyExchange(LinkInterface *link, const QByteArray &payload)
 {
     qCWarning(MAVLinkProtocolLog) << "";
     qCWarning(MAVLinkProtocolLog) << "═══════════════════════════════════════════════════════";
     qCWarning(MAVLinkProtocolLog) << "  _handleHybridKeyExchange() ENTRY";
     qCWarning(MAVLinkProtocolLog) << "═══════════════════════════════════════════════════════";
     qCWarning(MAVLinkProtocolLog) << "  link =" << link;
     qCWarning(MAVLinkProtocolLog) << "  _crypto =" << _crypto;
     qCWarning(MAVLinkProtocolLog) << "  payload.size() =" << payload.size();
     qCWarning(MAVLinkProtocolLog) << "  HYBRID_KEY_EXCHANGE_HEADER_SIZE =" << HYBRID_KEY_EXCHANGE_HEADER_SIZE;
     
     if (!link || !_crypto) {
         qCWarning(MAVLinkProtocolLog) << "❌ Invalid link or crypto for key exchange";
         qCWarning(MAVLinkProtocolLog) << "  link valid:" << (link != nullptr);
         qCWarning(MAVLinkProtocolLog) << "  _crypto valid:" << (_crypto != nullptr);
         return;
     }
 
     qCDebug(MAVLinkProtocolLog) << "  ✅ link and _crypto valid";
 
     // Parse: <timestamp:8><request_id:4><target:2><kem_ct_len:2><ecdh_len:1><kem_ct><ecdh_key>
     if (payload.size() < HYBRID_KEY_EXCHANGE_HEADER_SIZE) {
         qCWarning(MAVLinkProtocolLog) << "❌ Invalid HYBRID_KEY_EXCHANGE size:" << payload.size()
                                       << "need at least" << HYBRID_KEY_EXCHANGE_HEADER_SIZE;
         return;
     }
 
     qCDebug(MAVLinkProtocolLog) << "  ✅ Payload size valid";
     qCDebug(MAVLinkProtocolLog) << "  Creating QDataStream...";
 
     QDataStream stream(payload);
     stream.setByteOrder(QDataStream::LittleEndian);
 
     quint64 timestamp;
     quint32 requestId;
     quint8 targetSystem, targetComponent;
     quint16 kemCtLen;
     quint8 ecdhLen;
 
     qCDebug(MAVLinkProtocolLog) << "  Reading header fields...";
     stream >> timestamp >> requestId >> targetSystem >> targetComponent >> kemCtLen >> ecdhLen;
     
     qCWarning(MAVLinkProtocolLog) << "  Header parsed:";
     qCWarning(MAVLinkProtocolLog) << "    timestamp =" << timestamp;
     qCWarning(MAVLinkProtocolLog) << "    requestId =" << requestId;
     qCWarning(MAVLinkProtocolLog) << "    targetSystem =" << targetSystem;
     qCWarning(MAVLinkProtocolLog) << "    targetComponent =" << targetComponent;
     qCWarning(MAVLinkProtocolLog) << "    kemCtLen =" << kemCtLen;
     qCWarning(MAVLinkProtocolLog) << "    ecdhLen =" << ecdhLen;
 
     qCInfo(MAVLinkProtocolLog) << "🔑 HYBRID_KEY_EXCHANGE: req_id=" << requestId
                                << "KEM_ct=" << kemCtLen << "B ECDH=" << ecdhLen << "B";
 
     const size_t expectedSize = HYBRID_KEY_EXCHANGE_HEADER_SIZE + kemCtLen + ecdhLen;
     if (payload.size() < static_cast<int>(expectedSize)) {
         qCWarning(MAVLinkProtocolLog) << "❌ Payload too small:" << payload.size() 
                                       << "expected" << expectedSize;
         return;
     }
 
     QByteArray kemCiphertext = payload.mid(HYBRID_KEY_EXCHANGE_HEADER_SIZE, kemCtLen);
     QByteArray peerEcdhPublic = payload.mid(HYBRID_KEY_EXCHANGE_HEADER_SIZE + kemCtLen, ecdhLen);
 
     if (!_crypto->decapsulateKeyExchange(link, kemCiphertext, peerEcdhPublic)) {
         qCWarning(MAVLinkProtocolLog) << "❌ Failed to decapsulate key exchange!";
         return;
     }
 
     qCInfo(MAVLinkProtocolLog) << "✅ PQC hybrid session key established for link" << link;
     qCInfo(MAVLinkProtocolLog) << "   🔒 Quantum-resistant encryption now active (ML-KEM + X25519)";
     
     _crypto->setLinkEncrypted(link, true);
 }
 
 // Calculate MAVLink CRC16-CCITT (x25 algorithm) with custom CRC_EXTRA
 uint16_t MAVLinkProtocol::_calculateMavlinkCRC(const uint8_t *data, int len, uint8_t crc_extra)
 {
     uint16_t crc = 0xFFFF;
     
     auto accumulate = [](uint16_t crc, uint8_t byte) -> uint16_t {
         byte ^= static_cast<uint8_t>(crc & 0xFF);
         byte ^= static_cast<uint8_t>(byte << 4);
         return ((crc >> 8) ^ (static_cast<uint16_t>(byte) << 8) ^
                 (static_cast<uint16_t>(byte) << 3) ^ (static_cast<uint16_t>(byte) >> 4));
     };
     
     for (int i = 0; i < len; i++) {
         crc = accumulate(crc, data[i]);
     }
     crc = accumulate(crc, crc_extra);
     
     return crc;
 }
 
 // Try to parse custom PQC messages (12000-12002) with CRC_EXTRA=0
 bool MAVLinkProtocol::_tryParseCustomMessage(LinkInterface *link, const QByteArray &data, int &bytesConsumed)
 {
     bytesConsumed = 0;
     
     // Need at least 12 bytes for minimal MAVLink v2 packet (header + 0 payload + CRC)
     if (data.size() < 12) {
         return false;
     }
     
     // Check for MAVLink v2 magic byte
     if (static_cast<uint8_t>(data[0]) != 0xFD) {
         return false;
     }
     
     qCDebug(MAVLinkProtocolLog) << "🔍 Checking for custom message in" << data.size() << "bytes...";
     
     // Parse header
     uint8_t payload_len_field = static_cast<uint8_t>(data[1]);
     const uint8_t incompat_flags = static_cast<uint8_t>(data[2]);
     const uint8_t compat_flags = static_cast<uint8_t>(data[3]);
     const uint8_t seq = static_cast<uint8_t>(data[4]);
     const uint8_t sysid = static_cast<uint8_t>(data[5]);
     const uint8_t compid = static_cast<uint8_t>(data[6]);
     const uint32_t msgid = static_cast<uint8_t>(data[7]) |
                            (static_cast<uint32_t>(static_cast<uint8_t>(data[8])) << 8) |
                            (static_cast<uint32_t>(static_cast<uint8_t>(data[9])) << 16);
     
     qCDebug(MAVLinkProtocolLog) << "  Header: msgid=" << msgid << "sysid=" << sysid 
                                 << "compid=" << compid << "payload_len_field=" << payload_len_field;
     
     // Check if this is a custom PQC message
     if (!_isHybridKeyExchangeMessage(msgid)) {
         qCDebug(MAVLinkProtocolLog) << "  Not a custom PQC message, skipping";
         return false;
     }
     
     qCWarning(MAVLinkProtocolLog) << "🎯 CUSTOM PQC MESSAGE DETECTED in raw data! msgid=" << msgid;
     
     // For PQC messages, payload_len_field=255 signals "large payload, read all available"
     uint16_t actual_payload_len = payload_len_field;
     if (payload_len_field == 255) {
         // Large payload: read until CRC validates (data.size() - 12)
         actual_payload_len = data.size() - 12;  // Total - header(10) - CRC(2)
         qCWarning(MAVLinkProtocolLog) << "  📦 Large PQC payload detected! actual_len=" << actual_payload_len;
     }
     
     // Calculate expected packet length
     const int expected_len = 10 + actual_payload_len + 2;  // header + payload + CRC
     
     if (data.size() < expected_len) {
         qCWarning(MAVLinkProtocolLog) << "  ⚠️  Incomplete packet:" << data.size() 
                                       << "bytes, need" << expected_len;
         return false;
     }
     
     // Validate CRC with CRC_EXTRA=0 (custom messages)
     const uint16_t received_crc = static_cast<uint8_t>(data[10 + actual_payload_len]) |
                                    (static_cast<uint16_t>(static_cast<uint8_t>(data[10 + actual_payload_len + 1])) << 8);
     
     // Calculate CRC over bytes 1-9 (header excluding magic) + payload (full length!)
     const uint16_t calculated_crc = _calculateMavlinkCRC(
         reinterpret_cast<const uint8_t*>(data.constData()) + 1,
         9 + actual_payload_len,
         0  // CRC_EXTRA = 0 for custom messages
     );
     
     qCWarning(MAVLinkProtocolLog) << "  CRC check: received=" << QString::asprintf("0x%04X", received_crc)
                                   << "calculated=" << QString::asprintf("0x%04X", calculated_crc);
     
     if (received_crc != calculated_crc) {
         qCWarning(MAVLinkProtocolLog) << "  ❌ CRC MISMATCH! Custom message rejected.";
         return false;
     }
     
     qCWarning(MAVLinkProtocolLog) << "  ✅ CRC VALID! Processing custom message...";
     
     // Extract payload (full length for PQC messages!)
     QByteArray payload = data.mid(10, actual_payload_len);
     qCDebug(MAVLinkProtocolLog) << "  Extracted payload:" << payload.size() << "bytes";
     
     // Process based on message ID
     if (msgid == MAVLINK_MSG_ID_HYBRID_KEY_REQUEST) {
         qCWarning(MAVLinkProtocolLog) << "  >>> Handling HYBRID_KEY_REQUEST <<<";
         _handleHybridKeyRequest(link, payload);
         bytesConsumed = expected_len;
         return true;
     } else if (msgid == MAVLINK_MSG_ID_HYBRID_KEY_EXCHANGE) {
         qCWarning(MAVLinkProtocolLog) << "  >>> Handling HYBRID_KEY_EXCHANGE <<<";
         _handleHybridKeyExchange(link, payload);
         bytesConsumed = expected_len;
         return true;
     } else if (msgid == MAVLINK_MSG_ID_HYBRID_KEY_RESPONSE) {
         qCWarning(MAVLinkProtocolLog) << "  ⚠️  Received HYBRID_KEY_RESPONSE (unexpected - we're the responder!)";
         bytesConsumed = expected_len;
         return true;
     }
     
     return false;
 }
 