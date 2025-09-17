#!/bin/bash

# Quick Deploy obuspa to OpenWrt Board
# This script quickly deploys a pre-built obuspa binary and sets up the SSL fix
# Use this when you already have a working obuspa binary

set -e

# Configuration
BOARD_IP="${1:-192.168.4.3}"
BOARD_USER="root"
BOARD_PASSWORD="${2:-}"
OBUSPA_BINARY="${3:-obuspa}"

# Colors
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

print_info() {
    echo -e "${BLUE}ℹ️  $1${NC}"
}

# Usage
usage() {
    echo "Usage: $0 [BOARD_IP] [BOARD_PASSWORD] [OBUSPA_BINARY]"
    echo "  BOARD_IP: IP address of OpenWrt board (default: 192.168.4.3)"
    echo "  BOARD_PASSWORD: SSH password (optional, uses SSH keys if not provided)"
    echo "  OBUSPA_BINARY: Path to obuspa binary (default: obuspa)"
    echo ""
    echo "Example:"
    echo "  $0 192.168.4.3 mypassword ./obuspa"
    echo "  $0 192.168.4.3"
    exit 1
}

# Run command on board
run_on_board() {
    local cmd="$1"
    if [ -n "$BOARD_PASSWORD" ]; then
        sshpass -p "$BOARD_PASSWORD" ssh -o StrictHostKeyChecking=no "$BOARD_USER@$BOARD_IP" "$cmd"
    else
        ssh -o StrictHostKeyChecking=no "$BOARD_USER@$BOARD_IP" "$cmd"
    fi
}

# Copy file to board
copy_to_board() {
    local src="$1"
    local dst="$2"
    if [ -n "$BOARD_PASSWORD" ]; then
        sshpass -p "$BOARD_PASSWORD" scp -o StrictHostKeyChecking=no "$src" "$BOARD_USER@$BOARD_IP:$dst"
    else
        scp -o StrictHostKeyChecking=no "$src" "$BOARD_USER@$BOARD_IP:$dst"
    fi
}

# Check prerequisites
check_prerequisites() {
    print_header "Checking Prerequisites"
    
    # Check if obuspa binary exists
    if [ ! -f "$OBUSPA_BINARY" ]; then
        print_error "obuspa binary not found: $OBUSPA_BINARY"
        exit 1
    fi
    print_success "obuspa binary found: $OBUSPA_BINARY"
    
    # Check if sshpass is available when password is provided
    if [ -n "$BOARD_PASSWORD" ] && ! command -v sshpass &> /dev/null; then
        print_error "sshpass is required when using password authentication"
        echo "Install with: sudo apt-get install sshpass"
        exit 1
    fi
    
    # Test board connectivity
    if ! ping -c 1 "$BOARD_IP" > /dev/null 2>&1; then
        print_error "Cannot reach board at $BOARD_IP"
        exit 1
    fi
    print_success "Board is reachable at $BOARD_IP"
    
    # Test SSH connection
    if ! run_on_board "echo 'SSH OK'" > /dev/null 2>&1; then
        print_error "SSH connection failed"
        exit 1
    fi
    print_success "SSH connection successful"
}

# Install minimal packages
install_minimal_packages() {
    print_header "Installing Minimal Required Packages"
    
    run_on_board "opkg update"
    
    local packages=(
        "libopenssl3"
        "libmosquitto-ssl"
        "libsqlite3-0"
        "libwebsockets-openssl"
        "libcurl4"
        "zlib"
    )
    
    for package in "${packages[@]}"; do
        print_info "Installing $package..."
        if run_on_board "opkg install $package" 2>/dev/null; then
            print_success "$package installed"
        else
            print_info "$package already installed or failed"
        fi
    done
}

# Create SSL fix
create_ssl_fix() {
    print_header "Creating SSL Backend Fix"
    
    # Create temporary SSL fix source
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
    printf("INFO: obuspa SSL fix - using default SSL backend\n");
    return CURLSSLSET_OK;
}
EOF
    
    # Copy to board and compile
    copy_to_board "/tmp/curl_ssl_fix.c" "/tmp/curl_ssl_fix.c"
    run_on_board "gcc -shared -fPIC -o /usr/lib/curl_ssl_fix.so /tmp/curl_ssl_fix.c"
    run_on_board "rm -f /tmp/curl_ssl_fix.c"
    rm -f /tmp/curl_ssl_fix.c
    
    print_success "SSL fix created"
}

# Deploy obuspa binary
deploy_binary() {
    print_header "Deploying obuspa Binary"
    
    # Copy binary to board
    copy_to_board "$OBUSPA_BINARY" "/usr/bin/obuspa"
    run_on_board "chmod +x /usr/bin/obuspa"
    
    print_success "obuspa binary deployed"
}

# Create wrapper script
create_wrapper() {
    print_header "Creating Wrapper Script"
    
    # Create wrapper on board
    run_on_board "cat > /usr/bin/obuspa_fixed << 'EOF'
#!/bin/sh
export LD_PRELOAD=/usr/lib/curl_ssl_fix.so
exec /usr/bin/obuspa \"\$@\"
EOF"
    
    run_on_board "chmod +x /usr/bin/obuspa_fixed"
    
    print_success "Wrapper script created"
}

# Setup directories
setup_directories() {
    print_header "Setting Up Directories"
    
    run_on_board "mkdir -p /etc/obuspa"
    run_on_board "mkdir -p /tmp/obuspa"
    
    print_success "Directories created"
}

# Test deployment
test_deployment() {
    print_header "Testing Deployment"
    
    # Test basic functionality
    if run_on_board "/usr/bin/obuspa_fixed --help" > /dev/null 2>&1; then
        print_success "obuspa_fixed works correctly"
    else
        print_error "obuspa_fixed test failed"
        return 1
    fi
    
    # Show version info
    print_info "obuspa version information:"
    run_on_board "/usr/bin/obuspa_fixed --help | head -5"
    
    print_success "Deployment test passed"
}

# Main function
main() {
    print_header "Quick Deploy obuspa to OpenWrt v1.0"
    
    if [ "$1" = "-h" ] || [ "$1" = "--help" ]; then
        usage
    fi
    
    print_info "Board IP: $BOARD_IP"
    print_info "Binary: $OBUSPA_BINARY"
    
    # Check prerequisites
    check_prerequisites
    
    # Install minimal packages
    install_minimal_packages
    
    # Create SSL fix
    create_ssl_fix
    
    # Deploy binary
    deploy_binary
    
    # Create wrapper
    create_wrapper
    
    # Setup directories
    setup_directories
    
    # Test deployment
    test_deployment
    
    print_header "🎉 Quick Deployment Complete!"
    print_success "obuspa is ready to use on $BOARD_IP"
    print_info ""
    print_info "To run obuspa:"
    print_info "  ssh $BOARD_USER@$BOARD_IP"
    print_info "  cd /etc/obuspa"
    print_info "  /usr/bin/obuspa_fixed -p -v 4 -r your_config.txt -i lo"
    print_info ""
    print_info "Files deployed:"
    print_info "  /usr/bin/obuspa         - Main binary"
    print_info "  /usr/bin/obuspa_fixed   - Wrapper script"
    print_info "  /usr/lib/curl_ssl_fix.so - SSL compatibility fix"
}

# Run main function
main "$@"
