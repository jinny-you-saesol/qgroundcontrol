cmake_minimum_required(VERSION 3.0)

# PQC Hybrid Crypto Library
add_library(pqc_hybrid_crypto STATIC
    pqc_hybrid_crypto.c
    pqc_hybrid_crypto.h
)

# Determine OpenSSL include directory
# Check various possible locations in order of preference
set(SSL_INCLUDE "")
set(SSL_LIB "")

# Try installed AWS-LC first
if(EXISTS "/home/jinny/aws-lc-install/include/openssl/base.h")
    set(SSL_INCLUDE "/home/jinny/aws-lc-install/include")
    set(SSL_LIB "/home/jinny/aws-lc-install/lib/libcrypto.so")
    message(STATUS "PQC: Using installed AWS-LC at ${SSL_INCLUDE}")
# Try build directory AWS-LC
elseif(EXISTS "/home/jinny/aws-lc/include/openssl/base.h")
    set(SSL_INCLUDE "/home/jinny/aws-lc/include")
    if(EXISTS "/home/jinny/aws-lc/build/crypto/libcrypto.so")
        set(SSL_LIB "/home/jinny/aws-lc/build/crypto/libcrypto.so")
    endif()
    message(STATUS "PQC: Using AWS-LC build at ${SSL_INCLUDE}")
# Try what CMake found
elseif(DEFINED OPENSSL_INCLUDE_DIR AND EXISTS "${OPENSSL_INCLUDE_DIR}/openssl")
    set(SSL_INCLUDE "${OPENSSL_INCLUDE_DIR}")
    set(SSL_LIB "${OPENSSL_CRYPTO_LIBRARY}")
    message(STATUS "PQC: Using CMake-found OpenSSL at ${SSL_INCLUDE}")
else()
    message(WARNING "PQC: Could not find OpenSSL/AWS-LC includes, PQC may not work")
    set(SSL_INCLUDE "/usr/include")  # Fallback
    set(SSL_LIB "crypto")
endif()

# CRITICAL: AWS-LC includes MUST come BEFORE system includes to avoid conflicts
target_include_directories(pqc_hybrid_crypto PUBLIC 
    ${CMAKE_CURRENT_SOURCE_DIR}
)

# Add AWS-LC with highest priority using -I instead of -isystem
target_compile_options(pqc_hybrid_crypto PRIVATE "-I${SSL_INCLUDE}")

# Link against the configured OpenSSL library
if(SSL_LIB)
    target_link_libraries(pqc_hybrid_crypto PUBLIC ${SSL_LIB})
else()
    target_link_libraries(pqc_hybrid_crypto PUBLIC crypto)
endif()

# Test executable (optional)
#add_executable(pqc_hybrid_kex_aes_gcm pqc_hybrid_kex_aes_gcm.c)
#target_include_directories(pqc_hybrid_kex_aes_gcm PRIVATE ${PROJECT_SOURCE_DIR}/include)
#target_link_libraries(pqc_hybrid_kex_aes_gcm crypto)
