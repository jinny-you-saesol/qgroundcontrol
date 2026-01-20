# Quick Start: MAVLink Encryption in QGroundControl

## Step-by-Step Setup Guide

### 1. Prerequisites

#### Install Qt 6.6+ (Required)

| Platform | Installation |
|----------|--------------|
| **Windows** | Download Qt Online Installer from [qt.io](https://www.qt.io/download-qt-installer) and install Qt 6.6+ with MSVC 2019/2022 64-bit |
| **Linux** | Download Qt Online Installer or use `apt install qt6-base-dev qt6-declarative-dev` (Ubuntu 22.04+) |
| **macOS** | Download Qt Online Installer or `brew install qt@6` |

#### Install OpenSSL (Required for Encryption)

| Platform | Installation |
|----------|--------------|
| **Windows** | Download from [slproweb.com](https://slproweb.com/products/Win32OpenSSL.html) - Win64 OpenSSL recommended |
| **Linux** | `sudo apt install libssl-dev` |
| **macOS** | `brew install openssl` |

### 2. Build QGroundControl with Encryption Support

#### Windows
```powershell
cd E:\px4_workspace\qgroundcontrol
mkdir build
cd build
cmake .. -DCMAKE_BUILD_TYPE=Release -DCMAKE_PREFIX_PATH="C:\Qt\6.6.0\msvc2019_64"
cmake --build . --config Release
```

#### Linux
```bash
cd /path/to/qgroundcontrol
mkdir build
cd build
cmake .. -DCMAKE_BUILD_TYPE=Release -DCMAKE_PREFIX_PATH=~/Qt/6.6.0/gcc_64
cmake --build .
```

#### macOS
```bash
cd /path/to/qgroundcontrol
mkdir build
cd build
cmake .. -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_PREFIX_PATH=~/Qt/6.6.0/macos \
    -DOPENSSL_ROOT_DIR=/usr/local/opt/openssl
cmake --build .
```

> **Note**: Adjust `CMAKE_PREFIX_PATH` to match your Qt installation path.

### 3. Start the Encrypted Proxy

```bash
# Run the encryption proxy
python mavlink_proxy_with_encryption.py
```

**Note the encryption key printed in the console:**
```
✓ Generated encryption key: abc123def456...  (64 hex characters)
```

**Copy this key!** You'll need it for QGroundControl configuration.

### 4. Configure QGroundControl

#### Option A: Via Settings UI (Recommended)

1. Launch QGroundControl
2. Click the **Q icon** (top-left) → **Application Settings**
3. Select **MAVLink** tab
4. Check ☑ **Enable MAVLink encryption**
5. Paste the 64-character hex key in **Encryption Key (hex)** field
6. Click **OK**

#### Option B: Via Settings File (Advanced)

Edit QGroundControl settings file:
- Windows: `%APPDATA%\QGroundControl\QGroundControl.ini`
- Linux: `~/.config/QGroundControl/QGroundControl.ini`
- macOS: `~/Library/Preferences/org.qgroundcontrol.QGroundControl.plist`

Add these lines under `[MAVLink]` section:
```ini
[MAVLink]
enableEncryption=true
encryptionKey=your_64_character_hex_key_here
```

### 5. Connect to Proxy

1. In QGroundControl, click **Comm Links** (Q icon → Application Settings → Comm Links)
2. Add new connection:
   - **Type**: UDP
   - **Listening Port**: 14551
   - **Server Addresses**: (leave empty for listening mode)
3. **Connect**

### 6. Verify Operation

Check the console output for successful decryption:

```
[MAVLinkDecryptionLog] Successfully decrypted packet: 48 bytes -> 20 bytes
[MAVLinkDecryptionLog] Stats: total=100 encrypted=100 failures=0
```

You should see:
- ✅ Vehicle telemetry displaying normally
- ✅ Console shows "Successfully decrypted packet" messages
- ✅ No decryption errors

## Connection Diagram

```
┌──────────────┐       ┌──────────────────┐       ┌──────────────────┐
│              │       │                  │       │                  │
│  PX4 SITL    │───────│  Encryption      │───────│  QGroundControl  │
│  or Vehicle  │  UDP  │  Proxy (Python)  │  UDP  │  (with decrypt)  │
│              │ 14550 │                  │ 14551 │                  │
└──────────────┘       └──────────────────┘       └──────────────────┘
    Plain                Encrypts                   Decrypts
    MAVLink              messages                   automatically
```

## Quick Test with PX4 SITL

### Complete Test Sequence

```bash
# Terminal 1: Start PX4 SITL
cd /path/to/PX4-Autopilot
make px4_sitl gazebo

# Terminal 2: Start encrypted proxy
cd /path/to/qgroundcontrol
python mavlink_proxy_with_encryption.py
# Copy the encryption key from output

# Terminal 3: Start QGroundControl
cd /path/to/qgroundcontrol/build
./QGroundControl
# Configure encryption with the key from Terminal 2
# Connect to UDP port 14551
```

## Troubleshooting

### Problem: Build fails with OpenSSL errors
**Solution:**
```bash
# Ensure OpenSSL is installed
# Windows: Verify OpenSSL is in PATH
# Linux: sudo apt install libssl-dev
# macOS: brew install openssl

# Specify OpenSSL location explicitly
cmake .. -DOPENSSL_ROOT_DIR=/path/to/openssl
```

### Problem: "Encrypted packet detected but no decryption key set"
**Solution:**
1. Enable encryption in QGC settings
2. Paste the correct 64-character hex key
3. Restart QGroundControl

### Problem: "Decryption/authentication failed"
**Solution:**
1. Verify key matches exactly (64 hex characters)
2. Ensure proxy is using the same key
3. Check for copy-paste errors in the key

### Problem: No telemetry received
**Solution:**
1. Check proxy is running: `python mavlink_proxy_with_encryption.py`
2. Verify PX4/vehicle is connected to proxy (port 14550)
3. Verify QGC is connected to proxy (port 14551)
4. Enable encryption in QGC settings
5. Check console for errors

### Problem: Mixed encrypted/plain packets
**Solution:**
This is supported! The system auto-detects packet type.
- Encrypted packets: Decrypted automatically
- Plain packets: Passed through unchanged

## Using a Shared Key (Production)

For production use, use a pre-shared key instead of random generation:

### 1. Generate a secure key
```python
import secrets
key = secrets.token_bytes(32)
key_hex = key.hex()
print(f"Encryption key: {key_hex}")
# Save this key securely
```

### 2. Configure proxy with key
```python
# In mavlink_proxy_with_encryption.py, line 683:
forwarder = MAVProxyWithEncryption(
    enable_encryption=True,
    encryption_key=bytes.fromhex('your_64_char_hex_key_here')
)
```

### 3. Configure QGC with same key
Use the same 64-character hex key in QGC settings.

## Using Password-Based Key (Alternative)

### 1. Configure proxy with password
```python
# In mavlink_proxy_with_encryption.py, line 678:
forwarder = MAVProxyWithEncryption(
    enable_encryption=True,
    encryption_password="your-secure-password-here"
)
# Note the salt printed in console
```

### 2. Derive key for QGC
```python
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.backends import default_backend

password = "your-secure-password-here"
salt = bytes.fromhex('salt_from_proxy_output')  # Get from proxy console

kdf = PBKDF2HMAC(
    algorithm=hashes.SHA256(),
    length=32,
    salt=salt,
    iterations=100000,
    backend=default_backend()
)
key = kdf.derive(password.encode('utf-8'))
print(f"Key for QGC: {key.hex()}")
```

### 3. Use derived key in QGC
Paste the derived key into QGC settings.

## Security Best Practices

1. **Never share keys over insecure channels**
   - Use secure key exchange (e.g., USB, secure messaging)
   
2. **Store keys securely**
   - Avoid committing keys to version control
   - Use environment variables or secure vaults
   
3. **Rotate keys periodically**
   - Generate new keys for each session
   - Or implement key rotation policy

4. **Verify authentication**
   - Monitor for decryption failures
   - Check console logs regularly

## Performance Tips

1. **Hardware acceleration**
   - Modern CPUs have AES-NI instructions
   - Decryption is typically <1ms per packet

2. **Monitor statistics**
   ```cpp
   auto stats = MAVLinkProtocol::instance()->decryption()->getStatistics();
   qDebug() << "Encrypted packets:" << stats.encryptedPackets;
   qDebug() << "Failures:" << stats.decryptionFailures;
   ```

3. **Optimize for high-rate links**
   - Encryption adds ~32 bytes overhead per packet
   - Consider link bandwidth when planning

## Next Steps

- Read [MAVLINK_ENCRYPTION_INTEGRATION.md](MAVLINK_ENCRYPTION_INTEGRATION.md) for technical details
- Review encryption statistics in QGC
- Test with your specific vehicle/configuration
- Consider adding UI controls for key management

## Support

For issues or questions:
1. Check console logs for detailed error messages
2. Verify OpenSSL is properly installed and linked
3. Test with plain MAVLink first (disable encryption)
4. Review the troubleshooting section above

Happy flying with encrypted telemetry! 🚁🔒

