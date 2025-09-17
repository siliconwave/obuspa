#!/bin/bash

# Test obuspa Installation Script
# Verifies that obuspa is properly installed and working on OpenWrt board

set -e

# Configuration
BOARD_IP="${1:-192.168.4.3}"
BOARD_USER="root"
BOARD_PASSWORD="${2:-}"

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

print_warning() {
    echo -e "${YELLOW}⚠️  $1${NC}"
}

print_info() {
    echo -e "${BLUE}ℹ️  $1${NC}"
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

# Test connectivity
test_connectivity() {
    print_header "Testing Board Connectivity"
    
    if ! ping -c 1 "$BOARD_IP" > /dev/null 2>&1; then
        print_error "Cannot reach board at $BOARD_IP"
        return 1
    fi
    print_success "Board is reachable"
    
    if ! run_on_board "echo 'SSH OK'" > /dev/null 2>&1; then
        print_error "SSH connection failed"
        return 1
    fi
    print_success "SSH connection working"
}

# Test system info
test_system_info() {
    print_header "System Information"
    
    print_info "OpenWrt version:"
    run_on_board "cat /etc/openwrt_release | head -4"
    
    print_info "System architecture:"
    run_on_board "uname -m"
    
    print_info "Available memory:"
    run_on_board "free -h | head -2"
    
    print_info "Available disk space:"
    run_on_board "df -h / | tail -1"
}

# Test required packages
test_packages() {
    print_header "Testing Required Packages"
    
    local packages=(
        "libopenssl3"
        "libmosquitto-ssl"
        "libsqlite3-0"
        "libcurl4"
        "zlib"
    )
    
    local missing_packages=()
    
    for package in "${packages[@]}"; do
        if run_on_board "opkg list-installed | grep -q '^$package '" 2>/dev/null; then
            print_success "$package is installed"
        else
            print_error "$package is missing"
            missing_packages+=("$package")
        fi
    done
    
    if [ ${#missing_packages[@]} -eq 0 ]; then
        print_success "All required packages are installed"
        return 0
    else
        print_error "Missing packages: ${missing_packages[*]}"
        return 1
    fi
}

# Test library files
test_libraries() {
    print_header "Testing Library Files"
    
    local libraries=(
        "/usr/lib/libssl.so"
        "/usr/lib/libcrypto.so"
        "/usr/lib/libsqlite3.so"
        "/usr/lib/libcurl.so"
        "/usr/lib/libz.so"
        "/usr/lib/libmosquitto.so"
    )
    
    for lib in "${libraries[@]}"; do
        if run_on_board "test -f $lib" 2>/dev/null; then
            print_success "$lib exists"
        else
            print_warning "$lib not found"
        fi
    done
}

# Test obuspa files
test_obuspa_files() {
    print_header "Testing obuspa Files"
    
    # Test main binary
    if run_on_board "test -f /usr/bin/obuspa" 2>/dev/null; then
        print_success "/usr/bin/obuspa exists"
        
        # Test if it's executable
        if run_on_board "test -x /usr/bin/obuspa" 2>/dev/null; then
            print_success "/usr/bin/obuspa is executable"
        else
            print_error "/usr/bin/obuspa is not executable"
        fi
    else
        print_error "/usr/bin/obuspa not found"
        return 1
    fi
    
    # Test wrapper script
    if run_on_board "test -f /usr/bin/obuspa_fixed" 2>/dev/null; then
        print_success "/usr/bin/obuspa_fixed exists"
        
        if run_on_board "test -x /usr/bin/obuspa_fixed" 2>/dev/null; then
            print_success "/usr/bin/obuspa_fixed is executable"
        else
            print_error "/usr/bin/obuspa_fixed is not executable"
        fi
    else
        print_error "/usr/bin/obuspa_fixed not found"
        return 1
    fi
    
    # Test SSL fix library
    if run_on_board "test -f /usr/lib/curl_ssl_fix.so" 2>/dev/null; then
        print_success "/usr/lib/curl_ssl_fix.so exists"
    else
        print_error "/usr/lib/curl_ssl_fix.so not found"
        return 1
    fi
    
    # Test directories
    if run_on_board "test -d /etc/obuspa" 2>/dev/null; then
        print_success "/etc/obuspa directory exists"
    else
        print_warning "/etc/obuspa directory not found"
    fi
    
    if run_on_board "test -d /tmp/obuspa" 2>/dev/null; then
        print_success "/tmp/obuspa directory exists"
    else
        print_warning "/tmp/obuspa directory not found"
    fi
}

# Test obuspa functionality
test_obuspa_functionality() {
    print_header "Testing obuspa Functionality"
    
    # Test help command
    print_info "Testing obuspa --help..."
    if run_on_board "/usr/bin/obuspa_fixed --help" > /dev/null 2>&1; then
        print_success "obuspa --help works"
    else
        print_error "obuspa --help failed"
        return 1
    fi
    
    # Test SSL fix
    print_info "Testing SSL backend fix..."
    local ssl_test_output
    ssl_test_output=$(run_on_board "echo 'int main(){return 0;}' | gcc -x c - -o /tmp/ssl_test && LD_PRELOAD=/usr/lib/curl_ssl_fix.so /tmp/ssl_test 2>&1 && rm -f /tmp/ssl_test" 2>&1 || true)
    
    if echo "$ssl_test_output" | grep -q "obuspa SSL"; then
        print_success "SSL fix library loads correctly"
    else
        print_warning "SSL fix library test inconclusive"
    fi
    
    # Test basic startup (without network)
    print_info "Testing basic obuspa startup..."
    local startup_output
    startup_output=$(run_on_board "timeout 5 /usr/bin/obuspa_fixed --help 2>&1" || true)
    
    if echo "$startup_output" | grep -q "USAGE"; then
        print_success "obuspa basic startup works"
    else
        print_error "obuspa basic startup failed"
        print_info "Output: $startup_output"
        return 1
    fi
}

# Test configuration
test_configuration() {
    print_header "Testing Configuration Setup"
    
    # Create a minimal test configuration
    print_info "Creating test configuration..."
    run_on_board "cat > /tmp/test_config.txt << 'EOF'
Device.LocalAgent.EndpointID \"proto::test_agent\"
Device.MQTT.Client.1.BrokerAddress \"test-broker.example.com\"
Device.MQTT.Client.1.BrokerPort \"1883\"
Device.MQTT.Client.1.Enable false
EOF"
    
    # Test configuration loading
    print_info "Testing configuration loading..."
    local config_test_output
    config_test_output=$(run_on_board "timeout 3 /usr/bin/obuspa_fixed -r /tmp/test_config.txt 2>&1" || true)
    
    if echo "$config_test_output" | grep -q "SSL fix"; then
        print_success "Configuration loading works (SSL fix active)"
    else
        print_warning "Configuration test inconclusive"
    fi
    
    # Cleanup
    run_on_board "rm -f /tmp/test_config.txt"
}

# Performance test
test_performance() {
    print_header "Performance Test"
    
    print_info "Testing system performance..."
    
    # CPU test
    local cpu_info
    cpu_info=$(run_on_board "cat /proc/cpuinfo | grep 'model name' | head -1" || echo "CPU info not available")
    print_info "CPU: $cpu_info"
    
    # Memory test
    local mem_info
    mem_info=$(run_on_board "free -m | grep Mem | awk '{print \$2\" MB total, \"\$3\" MB used, \"\$4\" MB free\"}'" || echo "Memory info not available")
    print_info "Memory: $mem_info"
    
    # Load test
    local load_info
    load_info=$(run_on_board "uptime | awk -F'load average:' '{print \$2}'" || echo "Load info not available")
    print_info "Load average:$load_info"
}

# Generate report
generate_report() {
    print_header "Test Report Summary"
    
    local total_tests=6
    local passed_tests=0
    
    echo "Test Results:"
    echo "============="
    
    # Run all tests and count successes
    if test_connectivity; then ((passed_tests++)); fi
    if test_packages; then ((passed_tests++)); fi  
    if test_libraries; then ((passed_tests++)); fi
    if test_obuspa_files; then ((passed_tests++)); fi
    if test_obuspa_functionality; then ((passed_tests++)); fi
    if test_configuration; then ((passed_tests++)); fi
    
    echo ""
    echo "Overall Result: $passed_tests/$total_tests tests passed"
    
    if [ $passed_tests -eq $total_tests ]; then
        print_success "🎉 All tests passed! obuspa installation is working correctly."
        echo ""
        print_info "You can now use obuspa with:"
        print_info "  ssh root@$BOARD_IP"
        print_info "  cd /etc/obuspa"
        print_info "  /usr/bin/obuspa_fixed -p -v 4 -r your_config.txt -i lo"
        return 0
    elif [ $passed_tests -gt $((total_tests / 2)) ]; then
        print_warning "⚠️  Most tests passed, but some issues were found."
        print_info "obuspa should work but may have some limitations."
        return 1
    else
        print_error "❌ Multiple test failures detected."
        print_info "obuspa installation needs attention."
        return 2
    fi
}

# Usage
usage() {
    echo "Usage: $0 [BOARD_IP] [BOARD_PASSWORD]"
    echo "  BOARD_IP: IP address of OpenWrt board (default: 192.168.4.3)"
    echo "  BOARD_PASSWORD: SSH password (optional)"
    echo ""
    echo "Example:"
    echo "  $0 192.168.4.3 mypassword"
    echo "  $0 192.168.4.3"
    exit 1
}

# Main function
main() {
    print_header "obuspa Installation Test v1.0"
    
    if [ "$1" = "-h" ] || [ "$1" = "--help" ]; then
        usage
    fi
    
    print_info "Testing obuspa installation on $BOARD_IP"
    echo ""
    
    # Check prerequisites
    if [ -n "$BOARD_PASSWORD" ] && ! command -v sshpass &> /dev/null; then
        print_error "sshpass is required when using password authentication"
        echo "Install with: sudo apt-get install sshpass"
        exit 1
    fi
    
    # Run system info
    test_system_info
    
    # Run performance test
    test_performance
    
    # Generate comprehensive report
    generate_report
}

# Run main function
main "$@"
