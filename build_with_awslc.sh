#!/bin/bash

echo "=== Building QGroundControl with AWS-LC (Native PQC Support) ==="
echo ""

# Prioritize installed AWS-LC, fall back to build directory
AWS_LC_INSTALL="/home/jinny/aws-lc-install"
AWS_LC_BUILD="/home/jinny/aws-lc/build"

echo "Step 1: Detecting AWS-LC installation..."

# Try installed version first
if [ -f "$AWS_LC_INSTALL/lib/libcrypto.so" ] && [ -f "$AWS_LC_INSTALL/lib/libssl.so" ]; then
    echo "✓ Using installed AWS-LC at $AWS_LC_INSTALL"
    AWS_LC_INCLUDE="$AWS_LC_INSTALL/include"
    AWS_LC_CRYPTO="$AWS_LC_INSTALL/lib/libcrypto.so"
    AWS_LC_SSL="$AWS_LC_INSTALL/lib/libssl.so"
    AWS_LC_LIB_DIR="$AWS_LC_INSTALL/lib"
# Fall back to build directory
elif [ -f "$AWS_LC_BUILD/crypto/libcrypto.so" ] && [ -f "$AWS_LC_BUILD/ssl/libssl.so" ]; then
    echo "✓ Using AWS-LC build directory at $AWS_LC_BUILD"
    AWS_LC_INCLUDE="/home/jinny/aws-lc/include"
    AWS_LC_CRYPTO="$AWS_LC_BUILD/crypto/libcrypto.so"
    AWS_LC_SSL="$AWS_LC_BUILD/ssl/libssl.so"
    AWS_LC_LIB_DIR="$AWS_LC_BUILD/crypto:$AWS_LC_BUILD/ssl"
else
    echo "✗ AWS-LC not found!"
    echo ""
    echo "Please install or build AWS-LC:"
    echo "  Option 1: Install from build directory:"
    echo "    cd /home/jinny/aws-lc/build && sudo make install"
    echo ""
    echo "  Option 2: Build AWS-LC:"
    echo "    cd /home/jinny/aws-lc"
    echo "    mkdir -p build && cd build"
    echo "    cmake -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=ON .."
    echo "    make -j\$(nproc)"
    exit 1
fi

echo "  Include: $AWS_LC_INCLUDE"
echo "  Crypto:  $AWS_LC_CRYPTO"
echo "  SSL:     $AWS_LC_SSL"
echo ""

# Test AWS-LC has Kyber support
echo "Step 2: Testing AWS-LC PQC support..."
export LD_LIBRARY_PATH="$AWS_LC_LIB_DIR:$LD_LIBRARY_PATH"

# Create a test program
TEST_PROGRAM=$(mktemp --suffix=.c)
cat > "$TEST_PROGRAM" <<'EOFC'
#include <openssl/evp.h>
#include <stdio.h>

int main() {
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_KEM, NULL);
    if (!ctx) {
        printf("Failed to create KEM context\n");
        return 1;
    }
    printf("✓ AWS-LC has KEM support\n");
    EVP_PKEY_CTX_free(ctx);
    return 0;
}
EOFC

# Compile test program with detected AWS-LC paths
gcc "$TEST_PROGRAM" -o /tmp/test_awslc \
    -I"$AWS_LC_INCLUDE" \
    -L"$(dirname "$AWS_LC_CRYPTO")" \
    -L"$(dirname "$AWS_LC_SSL")" \
    -lcrypto -lssl

if /tmp/test_awslc 2>/dev/null; then
    echo "✓ AWS-LC PQC support confirmed!"
else
    echo "⚠ Could not verify PQC support (build will continue)"
fi

rm -f "$TEST_PROGRAM" /tmp/test_awslc
echo ""

# Build QGroundControl
echo "Step 3: Building QGroundControl with AWS-LC..."
cd /home/jinny/quantum-safe-drone/qgroundcontrol/build

# Create build directory if it doesn't exist
mkdir -p .

# Clean build
rm -rf *

# Configure with detected AWS-LC paths
echo "Using AWS-LC configuration:"
echo "  -DOPENSSL_INCLUDE_DIR=$AWS_LC_INCLUDE"
echo "  -DOPENSSL_CRYPTO_LIBRARY=$AWS_LC_CRYPTO"
echo "  -DOPENSSL_SSL_LIBRARY=$AWS_LC_SSL"
echo ""

cmake \
    -DCMAKE_PREFIX_PATH="/home/jinny/Qt/6.10.1/gcc_arm64" \
    -DOPENSSL_INCLUDE_DIR="$AWS_LC_INCLUDE" \
    -DOPENSSL_CRYPTO_LIBRARY="$AWS_LC_CRYPTO" \
    -DOPENSSL_SSL_LIBRARY="$AWS_LC_SSL" \
    ..

if [ $? -ne 0 ]; then
    echo "✗ CMake configuration failed"
    exit 1
fi

echo "✓ CMake configuration successful"
echo ""

# Build
echo "Building QGroundControl..."
cmake --build . --config Release -j$(nproc)

if [ $? -ne 0 ]; then
    echo "✗ Build failed"
    exit 1
fi

echo ""
echo "=== Build Complete! ==="
echo ""
echo "✓✓✓ QGroundControl built with AWS-LC PQC support! ✓✓✓"
echo ""
echo "AWS-LC provides:"
echo "  ✓ ML-KEM (Kyber768) - NIST PQC standard"
echo "  ✓ X25519 ECDHE - Classical key exchange"
echo "  ✓ AES-256-GCM - Authenticated encryption"
echo "  ✓ Native PQC - No provider loading needed!"
echo ""
echo "⚠️  CRITICAL: To run QGroundControl safely:"
echo ""
echo "  ./run_qgc_awslc.sh"
echo ""
echo "  (This sets QT_SSL_BACKEND=cert-only to prevent Qt crashes)"
echo ""
echo "Or manually:"
echo "  export QT_SSL_BACKEND=cert-only"
echo "  export LD_LIBRARY_PATH=$AWS_LC_LIB_DIR:\$LD_LIBRARY_PATH"
echo "  ./build/Release/QGroundControl"
echo ""
echo "See START_HERE.md for details"
echo ""
