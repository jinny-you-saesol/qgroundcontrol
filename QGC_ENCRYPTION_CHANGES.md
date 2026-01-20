# MAVLink Encryption Implementation in QGroundControl

This document describes the changes made to QGroundControl to support bidirectional AES-256-GCM MAVLink encryption.

## Overview

QGroundControl now supports encrypted MAVLink communication with the following features:

- **Auto-detection**: Automatically detects encrypted vs. plain packets
- **Bidirectional encryption**: Decrypts incoming packets and encrypts outgoing commands
- **Per-link tracking**: Maintains encryption status per connection link
- **Visual indicator**: Shows encrypted/plain status on the map UI
- **Configurable**: Enable/disable encryption via settings with hex key input

## Architecture

### Before (Original QGC - Plain MAVLink Only)

#### Receive Path (Telemetry from Vehicle → QGC)

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                              RECEIVE PATH                                   │
└─────────────────────────────────────────────────────────────────────────────┘

  PX4 Vehicle                                            QGroundControl
 ┌───────────┐                                                    
 │  Telemetry│     Plain MAVLink (0xFD)                           
 │  Messages │─────────────────────────────────────────┐          
 └───────────┘                                         │          
                                                       ▼          
                                            ┌──────────────────┐  
                                            │  LinkInterface   │  
                                            │  (UDP socket)    │  
                                            └────────┬─────────┘  
                                                     │            
                                                     ▼            
                                            ┌──────────────────┐  
                                            │ MAVLinkProtocol  │  
                                            │ • receiveBytes() │  
                                            │                  │  
                                            │ • mavlink_parse()│  ← Direct parsing
                                            └────────┬─────────┘  
                                                     │            
                                                     ▼            
                                            ┌──────────────────┐  
                                            │    Vehicle       │  
                                            │ (update state)   │  
                                            └──────────────────┘  
```

#### Send Path (Commands from QGC → Vehicle)

```
┌────────────────────────────────────────────────────────────────────────────────────┐
│                                   SEND PATH                                        │
└────────────────────────────────────────────────────────────────────────────────────┘
                                                                                      
  QGroundControl                                                     PX4 Vehicle      
 ┌──────────────────────┐                                           ┌───────────┐    
 │ ┌──────────────────┐ │                                           │  Receive  │    
 │ │    Vehicle       │ │                                           │  Commands │    
 │ │ sendCommand()    │ │                                           └───────────┘    
 │ └────────┬─────────┘ │                                                 ▲          
 │          │           │                                                 │          
 │          ▼           │                                                 │          
 │ ┌──────────────────┐ │          Plain MAVLink (0xFD)                   │          
 │ │  LinkInterface   │ │─────────────────────────────────────────────────┘          
 │ │ writeBytes       │ │                                                            
 │ │ ThreadSafe()     │ │                                                            
 │ └──────────────────┘ │                                                            
 └──────────────────────┘                                                            
```

---

### After (With Encryption Support)

#### Receive Path (Encrypted Telemetry → Decrypt → QGC)

```
┌────────────────────────────────────────────────────────────────────────────────────┐
│                          RECEIVE PATH (with Decryption)                            │
└────────────────────────────────────────────────────────────────────────────────────┘
                                                                                      
  PX4 Vehicle        Crypto Proxy                   QGroundControl                    
 ┌───────────┐      ┌───────────┐      ┌──────────────────────────────────────────────┐
 │ Telemetry │      │           │      │ ┌──────────────┐                             │
 │ Messages  │────▶│ encrypt() │────▶│ │ LinkInterface│                             │
 └───────────┘      │           │      │ │ (UDP)        │                             │
   Plain            └───────────┘      │ └──────┬───────┘                             │
   (0xFD)            [len][nonce]      │        │ Encrypted bytes                     │
                     [cipher][tag]     │        ▼                                     │
                                       │ ┌──────────────────┐    ┌────────────────┐   │
                                       │ │ MAVLinkProtocol  │    │ MAVLinkCrypto  │   │
                                       │ │                  │    │                │   │
                                       │ │ • receiveBytes() │──▶│ • Detect       │   │
                                       │ │                  │◀──│ • AES-256-GCM  │   │
                                       │ │ • mavlink_parse()│    │ • setLink      │   │
                                       │ │                  │    │   Encrypted()  │   │
                                       │ └────────┬─────────┘    └────────────────┘   │
                                       │          │                                   │
                                       │          ▼                                   │
                                       │ ┌──────────────┐      ┌────────────────┐     │
                                       │ │ Vehicle      │────▶│ VehicleMapItem │     │
                                       │ │ setEncrypted │      │ .qml           │     │
                                       │ │ Connection() │      │ 🟢 Green ring  │    │
                                       │ └──────────────┘      └────────────────┘     │
                                       │                                              │
                                       └──────────────────────────────────────────────┘
```

#### Send Path (Commands from QGC → Encrypt → Proxy → Vehicle)

```
┌────────────────────────────────────────────────────────────────────────────────────┐
│                            SEND PATH (with Encryption)                             │
└────────────────────────────────────────────────────────────────────────────────────┘
                                                                                      
  QGroundControl                                      Crypto Proxy       PX4 Vehicle  
 ┌────────────────────────────────────────────┐      ┌───────────┐      ┌───────────┐
 │ ┌──────────────┐                           │      │           │      │  Receive  │
 │ │ Vehicle      │                           │      │ decrypt() │────▶│  Commands │
 │ │ sendCommand()│                           │      │           │      └───────────┘
 │ └──────┬───────┘                           │      └───────────┘        Plain      
 │        │                                   │            ▲              (0xFD)     
 │        ▼                                   │            │                         
 │ ┌──────────────┐      ┌────────────────┐   │            │                         
 │ │ LinkInterface│────▶│ MAVLinkCrypto  │   │            │                         
 │ │ writeBytes   │      │                │   │            │                         
 │ │ ThreadSafe() │◀────│ • isLink       │   │            │                         
 │ └──────┬───────┘      │   Encrypted()  │   │            │                         
 │        │              │ • encrypt()    │   │            │                         
 │        │              │   AES-256-GCM  │   │            │                         
 │        │              └────────────────┘   │            │                         
 │        │                                   │            │                         
 │        │                                   │  Encrypted │                         
 │        │                                   │            │            
 │        └───────────────────────────────────┼────────────┘                         
 │                     Send to UDP            │                                      
 └────────────────────────────────────────────┘                                      
```

---

### Component Overview

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                           QGroundControl Components                         │
├─────────────────────────────────────────────────────────────────────────────┤
│                                                                             │
│  ┌─────────────────┐                                                        │
│  │ MavlinkSettings │ ← NEW: enableEncryption, encryptionKey                 │
│  └────────┬────────┘                                                        │
│           │ load settings                                                   │
│           ▼                                                                 │
│  ┌──────────────────┐         ┌──────────────────┐                          │
│  │ MAVLinkProtocol  │───────▶│ MAVLinkCrypto    │ ← NEW                    │
│  │ (Singleton)      │         │                  │                          │
│  │                  │         │ • decrypt()      │                          │
│  │ • receiveBytes() │◀───────│ • encrypt()      │                          │
│  └────────┬─────────┘         │ • isLinkEncrypt  │                          │
│           │                   │   ed(link)       │                          │
│           │                   │ • linkStatus map │                          │
│           │                   └──────────────────┘                          │
│           │                            ▲                                    │
│           │                            │ encrypt outgoing                   │
│           │                   ┌────────┴─────────┐                          │
│           │                   │  LinkInterface   │ ← MODIFIED               │
│           │                   │ writeBytesThread │                          │
│           │                   │ Safe()           │                          │
│           │                   └──────────────────┘                          │
│           │                                                                 │
│           ▼                                                                 │
│  ┌──────────────────┐         ┌──────────────────┐                          │
│  │    Vehicle       │───────▶│ VehicleMapItem   │ ← MODIFIED               │
│  │ encryptedConnect │ bind    │ .qml             │                          │
│  │ ion property     │───────▶│ 🟢 encrypted     │                          │
│  └──────────────────┘         │ 🟠 plain         │                          │
│                               └──────────────────┘                          │
│                                                                             │
└─────────────────────────────────────────────────────────────────────────────┘
```

### Key Differences Summary

| Aspect | Before | After |
|--------|--------|-------|
| **Settings** | telemetry, forwarding only | + `enableEncryption`, `encryptionKey` |
| **Receive Path** | Direct `mavlink_parse_char()` | Decrypt first → then parse |
| **Send Path** | Plain bytes directly | Encrypt if link is encrypted → then send |
| **Vehicle** | No encryption status | + `encryptedConnection` property |
| **UI** | Standard vehicle icon | + Colored ring (green/orange) |
| **New Module** | None | `MAVLinkCrypto` (OpenSSL AES-256-GCM) |
| **Link Tracking** | None | Per-link encryption status map |

## Changed/Added Files

### New Files

| File | Description |
|------|-------------|
| `src/Comms/MAVLinkCrypto.h` | Header for encryption/decryption module |
| `src/Comms/MAVLinkCrypto.cc` | AES-256-GCM implementation using OpenSSL |

### Modified Files

| File | Changes |
|------|---------|
| `src/Comms/MAVLinkProtocol.h` | Added `_crypto` member, encryption methods |
| `src/Comms/MAVLinkProtocol.cc` | Integrated decryption in `receiveBytes()` |
| `src/Comms/LinkInterface.cc` | Added outgoing encryption in `writeBytesThreadSafe()` |
| `src/Comms/CMakeLists.txt` | Added `MAVLinkCrypto` sources |
| `src/CMakeLists.txt` | Added OpenSSL dependency (optional) |
| `src/Settings/MavlinkSettings.h` | Added `enableEncryption`, `encryptionKey` facts |
| `src/Settings/MavlinkSettings.cc` | Declared setting facts |
| `src/Settings/Mavlink.SettingsGroup.json` | Added encryption settings metadata |
| `src/Vehicle/Vehicle.h` | Added `encryptedConnection` Q_PROPERTY |
| `src/Vehicle/Vehicle.cc` | Implemented getter/setter for encryption status |
| `src/FlightMap/MapItems/VehicleMapItem.qml` | Added colored ring indicator |

## Key Components

### 1. MAVLinkCrypto Class

Core encryption/decryption module using OpenSSL AES-256-GCM.

**Packet Format:**
```
[4-byte length][12-byte nonce][ciphertext][16-byte auth tag]
```

**Key Methods:**

| Method | Description |
|--------|-------------|
| `decrypt(data)` | Decrypts AES-256-GCM encrypted packet |
| `encrypt(data)` | Encrypts plain MAVLink packet |
| `decryptIfEncrypted(data, link)` | Auto-detects and decrypts if needed |
| `isEncryptedPacket(data)` | Static method to detect encrypted packets |
| `isLinkEncrypted(link)` | Returns true if link receives encrypted data |
| `setLinkEncrypted(link, encrypted)` | Updates per-link encryption status |

**Detection Logic:**
```cpp
static bool isEncryptedPacket(const QByteArray &data) {
    if (data.size() < ENCRYPTED_MIN_SIZE) return false;
    
    // Read length field (big-endian)
    uint32_t declaredLength = /* parse first 4 bytes */;
    
    // Encrypted packets have length field matching actual size
    // Plain MAVLink starts with 0xFD (v2) or 0xFE (v1)
    uint8_t firstByte = data[0];
    bool looksLikePlainMAVLink = (firstByte == 0xFD || firstByte == 0xFE);
    
    return !looksLikePlainMAVLink && (declaredLength == data.size());
}
```

### 2. MAVLinkProtocol Integration

**Receive Path (`receiveBytes`):**

```cpp
void MAVLinkProtocol::receiveBytes(LinkInterface *link, const QByteArray &data) {
    QByteArray processedData = data;
    
    // Step 1: Decrypt if encryption is enabled
    if (_crypto && _crypto->isEnabled()) {
        processedData = _crypto->decryptIfEncrypted(data, link);
        
        // Step 2: Update vehicle encryption status for UI
        if (_crypto->lastPacketWasEncrypted()) {
            _updateVehicleEncryptionStatus(sysid, true);
        }
    }
    
    // Step 3: Parse MAVLink as usual
    mavlink_parse_char(..., processedData, ...);
}
```

### 3. LinkInterface Outgoing Encryption

**Send Path (`writeBytesThreadSafe`):**

```cpp
void LinkInterface::writeBytesThreadSafe(const char *bytes, int length) {
    QByteArray data(bytes, length);
    
    MAVLinkCrypto *crypto = MAVLinkProtocol::instance()->crypto();
    
    // Only encrypt if:
    // 1. Crypto module exists
    // 2. Encryption is enabled in settings
    // 3. Valid key is set
    // 4. This specific link has received encrypted packets
    if (crypto && 
        crypto->isEnabled() && 
        crypto->hasValidKey() && 
        crypto->isLinkEncrypted(this)) {
        
        QByteArray encryptedData = crypto->encrypt(data);
        if (!encryptedData.isEmpty()) {
            data = encryptedData;
        }
    }
    
    // Send via actual link
    QMetaObject::invokeMethod(this, "_writeBytes", Qt::AutoConnection, data);
}
```

### 4. Per-Link Encryption Tracking

Since `MAVLinkProtocol` is a singleton shared across all connections, encryption status is tracked per-link:

```cpp
class MAVLinkCrypto {
private:
    QHash<LinkInterface*, bool> _linkEncryptionStatus;
    
public:
    bool isLinkEncrypted(LinkInterface *link) const {
        return _linkEncryptionStatus.value(link, false);
    }
    
    void setLinkEncrypted(LinkInterface *link, bool encrypted) {
        // Once encrypted, stays encrypted (prevents flickering)
        if (encrypted || !_linkEncryptionStatus.value(link, false)) {
            _linkEncryptionStatus[link] = encrypted;
        }
    }
};
```

### 5. Vehicle UI Status

**Vehicle.h:**
```cpp
Q_PROPERTY(bool encryptedConnection READ encryptedConnection 
           WRITE setEncryptedConnection NOTIFY encryptedConnectionChanged)
```

**VehicleMapItem.qml:**
```qml
Rectangle {
    width: vehicleIcon.width + 8
    height: vehicleIcon.height + 8
    radius: width / 2
    color: "transparent"
    border.width: 3
    border.color: vehicle.encryptedConnection ? "#00FF00" : "#FFA500"
    // Green = encrypted, Orange = plain
}
```

## Configuration

### Settings Location

| Platform | Path |
|----------|------|
| Windows | `%APPDATA%\QGroundControl\QGroundControl.ini` |
| Linux | `~/.config/QGroundControl/QGroundControl.ini` |
| macOS | `~/Library/Preferences/org.qgroundcontrol.QGroundControl.plist` |

### Settings Schema

```json
{
    "name": "enableEncryption",
    "shortDesc": "Enable MAVLink encryption",
    "type": "bool",
    "default": true,
    "qgcRebootRequired": false
},
{
    "name": "encryptionKey",
    "shortDesc": "Encryption Key (hex)",
    "type": "string",
    "default": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
}
```

### INI File Example

```ini
[MAVLink]
enableEncryption=true
encryptionKey=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
```

## Data Flow Diagrams

### Receive Flow (Decryption)

```
UDP Packet                LinkInterface              MAVLinkProtocol           MAVLinkCrypto
    │                          │                          │                          │
    │ encrypted bytes          │                          │                          │
    ├─────────────────────────▶│                          │                          │
    │                          │ receiveBytes(link, data) │                          │
    │                          ├─────────────────────────▶│                          │
    │                          │                          │ decryptIfEncrypted()     │
    │                          │                          ├─────────────────────────▶│
    │                          │                          │                          │ isEncryptedPacket()
    │                          │                          │                          │ decrypt()
    │                          │                          │                          │ setLinkEncrypted(true)
    │                          │                          │◀─────────────────────────┤ plain bytes
    │                          │                          │                          │
    │                          │                          │ mavlink_parse_char()     │
    │                          │                          │ updateVehicleStatus()    │
    │                          │                          │                          │
```

### Send Flow (Encryption)

```
Vehicle Command            LinkInterface              MAVLinkCrypto
    │                          │                          │
    │ sendMessage()            │                          │
    ├─────────────────────────▶│                          │
    │                          │ writeBytesThreadSafe()   │
    │                          │                          │
    │                          │ isLinkEncrypted(this)?   │
    │                          ├─────────────────────────▶│
    │                          │◀─────────────────────────┤ true
    │                          │                          │
    │                          │ encrypt(data)            │
    │                          ├─────────────────────────▶│
    │                          │◀─────────────────────────┤ encrypted bytes
    │                          │                          │
    │                          │ _writeBytes() → UDP      │
    │                          │                          │
```

## Build Requirements

### Dependencies

- **OpenSSL** (optional but required for encryption)
  - Windows: Win64 OpenSSL from [slproweb.com](https://slproweb.com/products/Win32OpenSSL.html)
  - Linux: `sudo apt install libssl-dev`
  - macOS: `brew install openssl`

### CMake Configuration

```cmake
# src/CMakeLists.txt
find_package(OpenSSL)

if(OPENSSL_FOUND)
    add_compile_definitions(QGC_OPENSSL_AVAILABLE)
    target_include_directories(${PROJECT_NAME} PRIVATE ${OPENSSL_INCLUDE_DIR})
    target_link_libraries(${PROJECT_NAME} PRIVATE ${OPENSSL_LIBRARIES})
endif()
```

### Conditional Compilation

```cpp
#ifdef QGC_OPENSSL_AVAILABLE
    // OpenSSL-based AES-256-GCM encryption
    #include <openssl/evp.h>
    #include <openssl/rand.h>
#else
    // Stub implementation - encryption disabled
    QByteArray MAVLinkCrypto::decrypt(...) { return QByteArray(); }
#endif
```

## Statistics & Debugging

### Enable Debug Logging

```bash
# Linux/macOS
export QT_LOGGING_RULES="MAVLinkCryptoLog=true;MAVLinkProtocolLog=true;LinkInterfaceLog=true"

# Windows PowerShell
$env:QT_LOGGING_RULES="MAVLinkCryptoLog=true;MAVLinkProtocolLog=true;LinkInterfaceLog=true"
```

### Access Statistics Programmatically

```cpp
auto stats = MAVLinkProtocol::instance()->crypto()->getStatistics();
qDebug() << "Total packets:" << stats.totalPackets;
qDebug() << "Encrypted:" << stats.encryptedPackets;
qDebug() << "Decryption failures:" << stats.decryptionFailures;
```

## Security Notes

1. **Key Management**: The default key is for testing only. Generate secure random keys for production.
2. **Key Exchange**: Keys must be shared securely (not over plaintext channels).
3. **Nonce Uniqueness**: Each encryption uses a cryptographically random 12-byte nonce.
4. **Authentication**: AES-GCM provides authenticated encryption (integrity + confidentiality).

## Compatibility

- **Plain MAVLink**: Fully supported. Auto-detected and passed through unchanged.
- **Mixed Mode**: Supports links with both encrypted and plain packets.
- **MAVLink v1/v2**: Both versions supported after decryption.

