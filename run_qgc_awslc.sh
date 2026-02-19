#!/bin/bash
#
# ⚠️  CRITICAL: ALWAYS USE THIS SCRIPT TO RUN QGC WITH AWS-LC!
#
# Running QGC directly will cause a segmentation fault!
# This script sets QT_SSL_BACKEND=cert-only to prevent Qt's OpenSSL TLS backend
# from conflicting with AWS-LC.
#

echo "================================================"
echo "  🚀 QGroundControl with PQC (AWS-LC)"
echo "================================================"
echo ""

# Check if QT_SSL_BACKEND is already set
if [ -n "$QT_SSL_BACKEND" ] && [ "$QT_SSL_BACKEND" != "cert-only" ]; then
    echo "⚠️  WARNING: QT_SSL_BACKEND is set to '$QT_SSL_BACKEND'"
    echo "⚠️  Overriding to 'cert-only' to prevent crashes..."
    echo ""
fi

# Detect AWS-LC location (installed vs build)
if [ -d "/home/jinny/aws-lc-install/lib" ]; then
    AWS_LC_LIB="/home/jinny/aws-lc-install/lib"
    echo "📦 Using installed AWS-LC: /home/jinny/aws-lc-install"
elif [ -d "/home/jinny/aws-lc/build" ]; then
    AWS_LC_LIB="/home/jinny/aws-lc/build/crypto:/home/jinny/aws-lc/build/ssl"
    echo "📦 Using AWS-LC build directory: /home/jinny/aws-lc/build"
else
    echo "⚠️  Warning: AWS-LC not found, using system libraries"
    AWS_LC_LIB=""
fi

echo "✅ QT_SSL_BACKEND=cert-only (prevents Qt TLS crash)"
echo "✅ PQC hybrid crypto enabled (ML-KEM + X25519)"
echo ""
echo "📡 Waiting for drone connection..."
echo "   (Legacy encryption will be used until drone supports PQC)"
echo ""

# Disable Qt's OpenSSL TLS backend (CRITICAL!)
export QT_SSL_BACKEND=cert-only

# Set library path if AWS-LC was found
if [ -n "$AWS_LC_LIB" ]; then
    export LD_LIBRARY_PATH="$AWS_LC_LIB:$LD_LIBRARY_PATH"
fi

export QT_LOGGING_RULES=Comms.MAVLinkCrypto.debug=true;Comms.MAVLinkProtocol.debug=true

cd /home/jinny/quantum-safe-drone/qgroundcontrol/build
exec ./Release/QGroundControl "$@"
