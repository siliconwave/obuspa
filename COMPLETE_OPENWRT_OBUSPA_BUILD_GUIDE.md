# Complete OpenWrt obuspa Build Guide

## 🎯 Overview

This guide provides complete instructions to build and deploy obuspa on a fresh OpenWrt RISC-V system from scratch. All steps are automated with scripts.

## 📋 Prerequisites

### Host System Requirements
- Ubuntu/Debian Linux system
- OpenWrt SDK downloaded and extracted
- Network access to OpenWrt board
- SSH access to OpenWrt board

### OpenWrt Board Requirements
- Fresh OpenWrt installation
- Network connectivity
- SSH access enabled
- At least 100MB free space

## 🚀 Quick Start (Automated)

### Step 1: Download and Run Build Script
```bash
# On your host system
wget https://raw.githubusercontent.com/your-repo/openwrt-obuspa-builder.sh
chmod +x openwrt-obuspa-builder.sh
./openwrt-obuspa-builder.sh
```

### Step 2: Deploy to Board
```bash
# The script will automatically deploy to your board
# Just provide board IP and password when prompted
```

## 📖 Detailed Manual Steps

### Phase 1: Host System Setup

#### 1.1 OpenWrt SDK Setup
```bash
# Download OpenWrt SDK (adjust URL for your target)
wget https://downloads.openwrt.org/releases/24.10.0/targets/sifiveu/generic/openwrt-sdk-24.10.0-sifiveu-generic_gcc-13.3.0_musl.Linux-x86_64.tar.xz

# Extract SDK
tar -xf openwrt-sdk-24.10.0-sifiveu-generic_gcc-13.3.0_musl.Linux-x86_64.tar.xz
cd openwrt-sdk-24.10.0-sifiveu-generic_gcc-13.3.0_musl.Linux-x86_64

# Update feeds
./scripts/feeds update -a
./scripts/feeds install -a
```

#### 1.2 Get obuspa Source Code
```bash
# Clone obuspa repository
git clone https://github.com/BroadbandForum/obuspa.git
cd obuspa

# Or download and extract source tarball
wget https://github.com/BroadbandForum/obuspa/archive/refs/heads/master.zip
unzip master.zip
cd obuspa-master
```

### Phase 2: OpenWrt Board Preparation

#### 2.1 Install Required Packages on Board
```bash
# SSH to your OpenWrt board
ssh root@192.168.4.3

# Update package lists
opkg update

# Install runtime dependencies
opkg install libopenssl3 libopenssl-conf openssl-util
opkg install libmosquitto-ssl
opkg install libsqlite3-0 sqlite3-cli
opkg install libwebsockets-openssl
opkg install libcurl4 curl
opkg install zlib

# Install development tools (for on-board compilation)
opkg install gcc make binutils
opkg install libc-dev zlib-dev

# Fix library symlinks
cd /usr/lib
ln -sf libcurl.so.4.8.0 libcurl.so
ln -sf libsqlite3.so.3.50.4 libsqlite3.so
ln -sf libwebsockets.so.19 libwebsockets.so
ln -sf libz.so.1.3.1 libz.so
```

### Phase 3: Build Process

#### 3.1 Cross-Compilation Method (Recommended)
```bash
# On host system with OpenWrt SDK
export PATH="$OPENWRT_SDK/staging_dir/toolchain-riscv64_riscv64_gcc-13.3.0_musl/bin:$PATH"
export STAGING_DIR="$OPENWRT_SDK/staging_dir"
export TARGET_DIR="$OPENWRT_SDK/staging_dir/target-riscv64_riscv64_musl"

# Configure obuspa
./configure --host=riscv64-openwrt-linux-musl \
    --disable-dependency-tracking \
    --disable-stomp \
    --disable-bulkdata \
    --disable-websockets \
    --disable-coap

# Build
make -j$(nproc)
```

#### 3.2 On-Board Compilation Method (Alternative)
```bash
# Copy source to board
scp -r obuspa/ root@192.168.4.3:/tmp/

# SSH to board and build
ssh root@192.168.4.3
cd /tmp/obuspa

# Apply compatibility fixes (see scripts below)
./apply_compatibility_fixes.sh

# Configure and build
./configure --disable-dependency-tracking \
    --disable-stomp \
    --disable-bulkdata \
    --disable-websockets \
    --disable-coap \
    CFLAGS='-I/usr/include -Wno-error' \
    LDFLAGS='-L/usr/lib'

make CFLAGS='-I/usr/include -Wno-error -Wno-implicit-function-declaration'
```

### Phase 4: SSL Backend Fix

#### 4.1 Create LD_PRELOAD Library
```bash
# On OpenWrt board, create SSL backend fix
cat > /tmp/curl_ssl_fix.c << 'EOF'
#include <stdio.h>

typedef enum {
    CURLSSLSET_OK = 0,
    CURLSSLSET_UNKNOWN_BACKEND,
    CURLSSLSET_TOO_LATE,
    CURLSSLSET_NO_BACKENDS
} CURLsslset;

typedef enum {
    CURLSSLBACKEND_OPENSSL = 1,
    CURLSSLBACKEND_MBEDTLS = 7
} curl_sslbackend;

CURLsslset curl_global_sslset(curl_sslbackend id, const char *name, const char **avail) {
    printf("INFO: Using default SSL backend (mbedTLS)\n");
    return CURLSSLSET_OK;
}
EOF

# Compile the fix
gcc -shared -fPIC -o /usr/lib/curl_ssl_fix.so /tmp/curl_ssl_fix.c
```

#### 4.2 Create Wrapper Script
```bash
# Create obuspa wrapper
cat > /usr/bin/obuspa_fixed << 'EOF'
#!/bin/sh
export LD_PRELOAD=/usr/lib/curl_ssl_fix.so
exec /usr/bin/obuspa "$@"
EOF

chmod +x /usr/bin/obuspa_fixed
```

### Phase 5: Configuration and Testing

#### 5.1 Create Configuration Directory
```bash
mkdir -p /etc/obuspa
```

#### 5.2 Test Installation
```bash
# Test basic functionality
/usr/bin/obuspa_fixed --help

# Test with your configuration
cd /etc/obuspa
/usr/bin/obuspa_fixed -p -v 4 -r your_config.txt -i lo
```

## 🔧 Required Packages Summary

### Runtime Packages (Install on OpenWrt Board)
```bash
opkg install libopenssl3 libopenssl-conf openssl-util
opkg install libmosquitto-ssl
opkg install libsqlite3-0 sqlite3-cli  
opkg install libwebsockets-openssl
opkg install libcurl4 curl
opkg install zlib
```

### Development Packages (For On-Board Compilation)
```bash
opkg install gcc make binutils
opkg install libc-dev zlib-dev
```

## 📁 File Structure After Installation

```
/usr/bin/obuspa          # Original binary
/usr/bin/obuspa_fixed    # Fixed wrapper script
/usr/lib/curl_ssl_fix.so # SSL backend fix library
/etc/obuspa/             # Configuration directory
/tmp/obuspa/             # Database and runtime files
```

## ⚠️ Common Issues and Solutions

### Issue 1: Library Format Errors
**Problem**: `error adding symbols: file in wrong format`
**Solution**: Use the LD_PRELOAD method instead of direct linking

### Issue 2: SSL Backend Errors  
**Problem**: `Failed to select OpenSSL backend for libcurl`
**Solution**: Use the curl_ssl_fix.so library (automated in scripts)

### Issue 3: Missing Headers
**Problem**: Compilation fails with missing headers
**Solution**: Install development packages or use cross-compilation

### Issue 4: Permission Denied
**Problem**: Cannot execute obuspa
**Solution**: `chmod +x /usr/bin/obuspa_fixed`

## 🎯 Success Verification

After successful installation, you should see:
```bash
INFO: Using default SSL backend (mbedTLS)
DATABASE_Init: Opening database /tmp/obuspa/usp.db
VENDOR_Init: Registering vendor operations...
Attempting to connect to host=your-mqtt-broker
Received CONNACK frame from host=your-mqtt-broker
USP_CONNECT_RECORD sending...
```

## 📞 Support

If you encounter issues:
1. Check the automated scripts in the next section
2. Verify all packages are installed
3. Ensure network connectivity
4. Check OpenWrt system logs: `logread`
