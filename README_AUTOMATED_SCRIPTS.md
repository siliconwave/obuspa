# OpenWrt obuspa Automated Build and Deployment Scripts

## 🎯 Overview

This collection of scripts provides complete automation for building and deploying obuspa on OpenWrt RISC-V systems. Choose the method that best fits your needs.

## 📁 Script Files

| Script | Purpose | Use Case |
|--------|---------|----------|
| `openwrt_obuspa_auto_builder.sh` | Complete automation from host | Fresh setup, cross-compilation |
| `install_obuspa_on_board.sh` | Build directly on OpenWrt board | On-board compilation |
| `quick_deploy_obuspa.sh` | Deploy pre-built binary | Already have binary |
| `COMPLETE_OPENWRT_OBUSPA_BUILD_GUIDE.md` | Detailed manual guide | Step-by-step instructions |

## 🚀 Quick Start Options

### Option 1: Complete Automation (Recommended)
**Use when**: Starting from scratch with fresh OpenWrt system
```bash
# Download and run the complete automation script
wget https://raw.githubusercontent.com/your-repo/openwrt_obuspa_auto_builder.sh
chmod +x openwrt_obuspa_auto_builder.sh
./openwrt_obuspa_auto_builder.sh
```

### Option 2: On-Board Build
**Use when**: You want to build directly on the OpenWrt board
```bash
# Copy script to OpenWrt board and run
scp install_obuspa_on_board.sh root@192.168.4.3:/tmp/
ssh root@192.168.4.3
cd /tmp
chmod +x install_obuspa_on_board.sh
./install_obuspa_on_board.sh
```

### Option 3: Quick Deploy
**Use when**: You already have a compiled obuspa binary
```bash
# Deploy existing binary
chmod +x quick_deploy_obuspa.sh
./quick_deploy_obuspa.sh 192.168.4.3 your_password ./obuspa
```

## 📋 Prerequisites

### Host System
- Ubuntu/Debian Linux
- `sshpass` package: `sudo apt-get install sshpass`
- Network access to OpenWrt board
- Internet connection (for downloading packages)

### OpenWrt Board
- Fresh OpenWrt 24.10.0 or later
- RISC-V 64-bit architecture
- Network connectivity
- SSH access enabled
- At least 100MB free space

## 🔧 Script Details

### 1. Complete Automation Script (`openwrt_obuspa_auto_builder.sh`)

**Features:**
- Downloads OpenWrt SDK automatically
- Clones obuspa source code
- Installs all required packages on board
- Builds obuspa with compatibility fixes
- Creates SSL backend fix
- Tests installation

**Usage:**
```bash
./openwrt_obuspa_auto_builder.sh
```

**Interactive prompts:**
- OpenWrt board IP address
- SSH password (optional)

### 2. On-Board Installation Script (`install_obuspa_on_board.sh`)

**Features:**
- Runs entirely on the OpenWrt board
- Downloads obuspa source directly
- Installs development packages
- Builds with compatibility fixes
- Creates all necessary files

**Usage:**
```bash
# Run ON the OpenWrt board
./install_obuspa_on_board.sh
```

### 3. Quick Deploy Script (`quick_deploy_obuspa.sh`)

**Features:**
- Deploys pre-built binary
- Installs minimal runtime packages
- Creates SSL compatibility fix
- Sets up wrapper script

**Usage:**
```bash
./quick_deploy_obuspa.sh [BOARD_IP] [PASSWORD] [BINARY_PATH]
```

**Examples:**
```bash
./quick_deploy_obuspa.sh 192.168.4.3 mypassword ./obuspa
./quick_deploy_obuspa.sh 192.168.4.3  # Uses SSH keys
```

## 📦 What Gets Installed

### Runtime Packages
- `libopenssl3`, `libopenssl-conf`, `openssl-util`
- `libmosquitto-ssl`
- `libsqlite3-0`, `sqlite3-cli`
- `libwebsockets-openssl`
- `libcurl4`, `curl`
- `zlib`

### Development Packages (for on-board builds)
- `gcc`, `make`, `binutils`
- `libc-dev`, `zlib-dev`

### Created Files
- `/usr/bin/obuspa` - Main binary
- `/usr/bin/obuspa_fixed` - Wrapper script with SSL fix
- `/usr/lib/curl_ssl_fix.so` - SSL compatibility library
- `/etc/obuspa/` - Configuration directory
- `/tmp/obuspa/` - Runtime directory

## 🎯 Usage After Installation

### Basic Usage
```bash
ssh root@192.168.4.3
cd /etc/obuspa
/usr/bin/obuspa_fixed -p -v 4 -r your_config.txt -i lo
```

### Command Line Options
- `-p` - Enable protocol tracing
- `-v 4` - Verbose logging level 4
- `-r config.txt` - Configuration file
- `-i lo` - Interface to bind to

### Example Configuration
Create `/etc/obuspa/mqtt_config.txt`:
```
Device.LocalAgent.EndpointID "proto::your_agent_id"
Device.MQTT.Client.1.BrokerAddress "your-mqtt-broker.com"
Device.MQTT.Client.1.BrokerPort "1883"
Device.MQTT.Client.1.Username "your_username"
Device.MQTT.Client.1.Password "your_password"
Device.MQTT.Client.1.Enable true
```

## 🔍 Troubleshooting

### Common Issues

#### 1. SSH Connection Failed
```bash
# Check connectivity
ping 192.168.4.3

# Test SSH manually
ssh root@192.168.4.3

# Install sshpass if using password
sudo apt-get install sshpass
```

#### 2. Package Installation Failed
```bash
# Update package lists
ssh root@192.168.4.3 "opkg update"

# Check available space
ssh root@192.168.4.3 "df -h"
```

#### 3. Build Failed
```bash
# Check logs
ssh root@192.168.4.3 "dmesg | tail -20"

# Check compiler
ssh root@192.168.4.3 "gcc --version"
```

#### 4. SSL Backend Error
```bash
# Verify SSL fix is loaded
ssh root@192.168.4.3 "ls -la /usr/lib/curl_ssl_fix.so"

# Test wrapper script
ssh root@192.168.4.3 "/usr/bin/obuspa_fixed --help"
```

### Debug Mode
Run scripts with debug output:
```bash
bash -x ./script_name.sh
```

## 🔄 Update Process

To update obuspa:
1. Get new source code
2. Run the appropriate script again
3. The scripts will overwrite existing installation

## 📊 Success Verification

After installation, you should see:
```
INFO: obuspa SSL fix - using default SSL backend
DATABASE_Init: Opening database /tmp/obuspa/usp.db
VENDOR_Init: Registering vendor operations...
Attempting to connect to host=your-mqtt-broker
Received CONNACK frame from host=your-mqtt-broker
```

## 🎉 Complete Example

```bash
# 1. Download automation script
wget https://raw.githubusercontent.com/your-repo/openwrt_obuspa_auto_builder.sh
chmod +x openwrt_obuspa_auto_builder.sh

# 2. Run automation (will prompt for board IP and password)
./openwrt_obuspa_auto_builder.sh

# 3. Create configuration file
scp your_config.txt root@192.168.4.3:/etc/obuspa/

# 4. Run obuspa
ssh root@192.168.4.3
cd /etc/obuspa
/usr/bin/obuspa_fixed -p -v 4 -r your_config.txt -i lo
```

## 📞 Support

For issues:
1. Check the troubleshooting section
2. Verify prerequisites are met
3. Run scripts in debug mode
4. Check OpenWrt system logs

The scripts are designed to be robust and handle most common scenarios automatically.
