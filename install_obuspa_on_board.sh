#!/bin/bash

# Install obuspa on OpenWrt Board Script
# This script installs all dependencies and builds obuspa directly on the OpenWrt board
# Run this script ON the OpenWrt board itself

set -e

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

print_header() {
    echo -e "${BLUE}================================${NC}"
    echo -e "${BLUE}$1${NC}"
    echo -e "${BLUE}================================${NC}"
}

print_success() {
    echo -e "${GREEN}✅ $1${NC}"
}

print_error() {
    echo -e "${RED}❌ $1${NC}"
}

print_warning() {
    echo -e "${YELLOW}⚠️  $1${NC}"
}

print_info() {
    echo -e "${BLUE}ℹ️  $1${NC}"
}

# Check if running on OpenWrt
check_openwrt() {
    if [ ! -f /etc/openwrt_release ]; then
        print_error "This script must be run on an OpenWrt system"
        exit 1
    fi
    
    print_info "Detected OpenWrt system:"
    cat /etc/openwrt_release
    echo
}

# Install required packages
install_packages() {
    print_header "Installing Required Packages"
    
    print_info "Updating package lists..."
    opkg update
    
    # Runtime dependencies
    local runtime_packages=(
        "libopenssl3"
        "libopenssl-conf"
        "openssl-util"
        "libmosquitto-ssl"
        "libsqlite3-0"
        "sqlite3-cli"
        "libwebsockets-openssl"
        "libcurl4"
        "curl"
        "zlib"
    )
    
    # Development packages
    local dev_packages=(
        "gcc"
        "make"
        "binutils"
        "libc-dev"
        "zlib-dev"
    )
    
    print_info "Installing runtime packages..."
    for package in "${runtime_packages[@]}"; do
        print_info "Installing $package..."
        if opkg install "$package" 2>/dev/null; then
            print_success "$package installed"
        else
            print_warning "$package installation failed or already installed"
        fi
    done
    
    print_info "Installing development packages..."
    for package in "${dev_packages[@]}"; do
        print_info "Installing $package..."
        if opkg install "$package" 2>/dev/null; then
            print_success "$package installed"
        else
            print_warning "$package installation failed or already installed"
        fi
    done
    
    print_success "Package installation completed"
}

# Fix library symlinks
fix_library_symlinks() {
    print_header "Fixing Library Symlinks"
    
    cd /usr/lib
    
    # Fix curl symlinks
    if [ -f "libcurl.so.4.8.0" ]; then
        ln -sf libcurl.so.4.8.0 libcurl.so
        ln -sf libcurl.so.4.8.0 libcurl.so.4
        print_success "Fixed curl symlinks"
    fi
    
    # Fix sqlite symlinks
    if [ -f "libsqlite3.so.3.50.4" ]; then
        ln -sf libsqlite3.so.3.50.4 libsqlite3.so
        ln -sf libsqlite3.so.3.50.4 libsqlite3.so.3
        print_success "Fixed sqlite symlinks"
    fi
    
    # Fix websockets symlinks
    if [ -f "libwebsockets.so.19" ]; then
        ln -sf libwebsockets.so.19 libwebsockets.so
        print_success "Fixed websockets symlinks"
    fi
    
    # Fix zlib symlinks
    if [ -f "libz.so.1.3.1" ]; then
        ln -sf libz.so.1.3.1 libz.so
        ln -sf libz.so.1.3.1 libz.so.1
        print_success "Fixed zlib symlinks"
    fi
    
    print_success "Library symlinks fixed"
}

# Create SSL backend compatibility fix
create_ssl_fix() {
    print_header "Creating SSL Backend Compatibility Fix"
    
    cat > /tmp/curl_ssl_fix.c << 'EOF'
// LD_PRELOAD library to fix curl SSL backend issue in obuspa
// This makes obuspa work with OpenWrt's mbedTLS-based curl
#include <stdio.h>

typedef enum {
    CURLSSLSET_OK = 0,
    CURLSSLSET_UNKNOWN_BACKEND,
    CURLSSLSET_TOO_LATE,
    CURLSSLSET_NO_BACKENDS
} CURLsslset;

typedef enum {
    CURLSSLBACKEND_NONE = 0,
    CURLSSLBACKEND_OPENSSL = 1,
    CURLSSLBACKEND_GNUTLS = 2,
    CURLSSLBACKEND_NSS = 3,
    CURLSSLBACKEND_MBEDTLS = 7
} curl_sslbackend;

// Intercept curl_global_sslset and always return success
CURLsslset curl_global_sslset(curl_sslbackend id, const char *name, const char **avail) {
    printf("INFO: obuspa SSL compatibility fix - using mbedTLS backend\n");
    return CURLSSLSET_OK;
}
EOF
    
    # Compile the SSL fix library
    gcc -shared -fPIC -o /usr/lib/curl_ssl_fix.so /tmp/curl_ssl_fix.c
    rm -f /tmp/curl_ssl_fix.c
    
    print_success "SSL compatibility fix created at /usr/lib/curl_ssl_fix.so"
}

# Create compatibility headers
create_compatibility_headers() {
    print_header "Creating Compatibility Headers"
    
    # Create OpenSSL compatibility header
    cat > /tmp/openssl_compat.h << 'EOF'
#ifndef OPENSSL_COMPAT_H
#define OPENSSL_COMPAT_H

// OpenSSL compatibility for minimal OpenWrt installation
#include <openssl/ssl.h>

// Define missing X509 verification constants if not available
#ifndef X509_V_OK
#define X509_V_OK 0
#endif

#ifndef X509_V_ERR_CERT_NOT_YET_VALID
#define X509_V_ERR_CERT_NOT_YET_VALID 9
#endif

#ifndef X509_V_ERR_CERT_HAS_EXPIRED
#define X509_V_ERR_CERT_HAS_EXPIRED 10
#endif

#ifndef X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT
#define X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT 18
#endif

#ifndef X509_V_ERR_SELF_SIGNED_CERT_IN_CHAIN
#define X509_V_ERR_SELF_SIGNED_CERT_IN_CHAIN 19
#endif

#ifndef X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY
#define X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY 20
#endif

#ifndef X509_V_ERR_CERT_UNTRUSTED
#define X509_V_ERR_CERT_UNTRUSTED 27
#endif

#ifndef X509_V_ERR_CERT_REJECTED
#define X509_V_ERR_CERT_REJECTED 28
#endif

#endif // OPENSSL_COMPAT_H
EOF
    
    # Create SQLite compatibility header
    cat > /tmp/sqlite_compat.h << 'EOF'
#ifndef SQLITE_COMPAT_H
#define SQLITE_COMPAT_H

// SQLite compatibility for missing constants
#ifndef SQLITE_STATIC
#define SQLITE_STATIC ((void(*)(void *))0)
#endif

#ifndef SQLITE_TRANSIENT
#define SQLITE_TRANSIENT ((void(*)(void *))-1)
#endif

#ifndef SQLITE_VERSION
#define SQLITE_VERSION "3.50.4"
#endif

#ifndef ZLIB_VERSION
#define ZLIB_VERSION "1.3.1"
#endif

#endif // SQLITE_COMPAT_H
EOF
    
    print_success "Compatibility headers created"
}

# Get obuspa source code
get_obuspa_source() {
    print_header "Getting obuspa Source Code"
    
    cd /tmp
    rm -rf obuspa_build
    mkdir -p obuspa_build
    cd obuspa_build
    
    # Try to download obuspa source
    if command -v wget >/dev/null 2>&1; then
        print_info "Downloading obuspa source with wget..."
        wget -O obuspa.zip https://github.com/BroadbandForum/obuspa/archive/refs/heads/master.zip
        if command -v unzip >/dev/null 2>&1; then
            unzip obuspa.zip
            mv obuspa-master obuspa
        else
            print_error "unzip not available, please manually copy obuspa source to /tmp/obuspa_build/obuspa/"
            exit 1
        fi
    elif command -v curl >/dev/null 2>&1; then
        print_info "Downloading obuspa source with curl..."
        curl -L -o obuspa.zip https://github.com/BroadbandForum/obuspa/archive/refs/heads/master.zip
        if command -v unzip >/dev/null 2>&1; then
            unzip obuspa.zip
            mv obuspa-master obuspa
        else
            print_error "unzip not available, please manually copy obuspa source to /tmp/obuspa_build/obuspa/"
            exit 1
        fi
    else
        print_warning "wget/curl not available"
        print_info "Please manually copy obuspa source to /tmp/obuspa_build/obuspa/"
        print_info "Press Enter when ready..."
        read
    fi
    
    if [ ! -d "obuspa" ]; then
        print_error "obuspa source not found in /tmp/obuspa_build/obuspa/"
        exit 1
    fi
    
    print_success "obuspa source code ready"
}

# Apply compatibility fixes to source
apply_compatibility_fixes() {
    print_header "Applying Compatibility Fixes"
    
    cd /tmp/obuspa_build/obuspa
    
    # Copy compatibility headers
    cp /tmp/openssl_compat.h .
    cp /tmp/sqlite_compat.h .
    
    # Apply fixes to source files that need compatibility headers
    if [ -f "src/core/device_security.c" ]; then
        sed -i '1i#include "openssl_compat.h"' src/core/device_security.c
        print_success "Applied OpenSSL compatibility to device_security.c"
    fi
    
    if [ -f "src/core/database.c" ]; then
        sed -i '1i#include "sqlite_compat.h"' src/core/database.c
        print_success "Applied SQLite compatibility to database.c"
    fi
    
    if [ -f "src/core/cli_server.c" ]; then
        sed -i '1i#include "sqlite_compat.h"' src/core/cli_server.c
        print_success "Applied SQLite compatibility to cli_server.c"
    fi
    
    print_success "Compatibility fixes applied"
}

# Build obuspa
build_obuspa() {
    print_header "Building obuspa"
    
    cd /tmp/obuspa_build/obuspa
    
    # Configure with minimal features to avoid problematic dependencies
    print_info "Configuring obuspa..."
    ./configure \
        --disable-dependency-tracking \
        --disable-stomp \
        --disable-bulkdata \
        --disable-websockets \
        --disable-coap \
        CFLAGS='-I/usr/include -I. -Wno-error -Wno-implicit-function-declaration -Wno-deprecated-declarations' \
        LDFLAGS='-L/usr/lib' \
        sqlite3_CFLAGS='-I/usr/include' \
        sqlite3_LIBS='-lsqlite3' \
        openssl_CFLAGS='-I/usr/include' \
        openssl_LIBS='-lssl -lcrypto' \
        libmosquitto_CFLAGS='-I/usr/include' \
        libmosquitto_LIBS='-lmosquitto'
    
    # Build with relaxed error checking
    print_info "Building obuspa..."
    make CFLAGS='-I/usr/include -I. -Wno-error -Wno-implicit-function-declaration -Wno-deprecated-declarations' -j2
    
    # Check if build was successful
    if [ -f "obuspa" ]; then
        print_success "obuspa built successfully"
        
        # Install the binary
        cp obuspa /usr/bin/
        chmod +x /usr/bin/obuspa
        print_success "obuspa installed to /usr/bin/obuspa"
    else
        print_error "Build failed"
        exit 1
    fi
}

# Create wrapper script
create_wrapper_script() {
    print_header "Creating Wrapper Script"
    
    cat > /usr/bin/obuspa_fixed << 'EOF'
#!/bin/sh
# obuspa wrapper with SSL backend compatibility fix
# This script automatically loads the SSL compatibility library

export LD_PRELOAD=/usr/lib/curl_ssl_fix.so
exec /usr/bin/obuspa "$@"
EOF
    
    chmod +x /usr/bin/obuspa_fixed
    print_success "Wrapper script created at /usr/bin/obuspa_fixed"
}

# Setup configuration directories
setup_directories() {
    print_header "Setting Up Directories"
    
    mkdir -p /etc/obuspa
    mkdir -p /tmp/obuspa
    
    print_success "Configuration directories created"
}

# Test installation
test_installation() {
    print_header "Testing Installation"
    
    # Test basic functionality
    if /usr/bin/obuspa_fixed --help > /dev/null 2>&1; then
        print_success "obuspa_fixed works correctly"
    else
        print_error "obuspa_fixed test failed"
        return 1
    fi
    
    print_success "Installation test passed"
}

# Cleanup
cleanup() {
    print_header "Cleaning Up"
    
    rm -rf /tmp/obuspa_build
    rm -f /tmp/openssl_compat.h /tmp/sqlite_compat.h
    
    print_success "Cleanup completed"
}

# Main function
main() {
    print_header "obuspa OpenWrt Board Installation Script v1.0"
    
    # Check if running on OpenWrt
    check_openwrt
    
    # Install packages
    install_packages
    
    # Fix library symlinks
    fix_library_symlinks
    
    # Create SSL compatibility fix
    create_ssl_fix
    
    # Create compatibility headers
    create_compatibility_headers
    
    # Get source code
    get_obuspa_source
    
    # Apply compatibility fixes
    apply_compatibility_fixes
    
    # Build obuspa
    build_obuspa
    
    # Create wrapper script
    create_wrapper_script
    
    # Setup directories
    setup_directories
    
    # Test installation
    test_installation
    
    # Cleanup
    cleanup
    
    print_header "🎉 Installation Complete!"
    print_success "obuspa is now installed and ready to use"
    print_info ""
    print_info "To use obuspa:"
    print_info "  cd /etc/obuspa"
    print_info "  /usr/bin/obuspa_fixed -p -v 4 -r your_config.txt -i lo"
    print_info ""
    print_info "Files installed:"
    print_info "  /usr/bin/obuspa         - Main binary"
    print_info "  /usr/bin/obuspa_fixed   - Wrapper script (recommended)"
    print_info "  /usr/lib/curl_ssl_fix.so - SSL compatibility library"
    print_info "  /etc/obuspa/            - Configuration directory"
}

# Run main function
main "$@"
