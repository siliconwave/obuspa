# OB-USP-AGENT with OpenWrt Automation

Open Broadband-User Services Platform-Agent (OB-USP-Agent) with **complete automation for OpenWrt RISC-V deployment**.

This is a reference implementation of the User Services Platform (USP) [specification](https://usp.technology) from an "Agent" perspective. USP is a remote management and control protocol where management entities are separated between the Agent and the Controller.

## 🚀 Quick Start for OpenWrt (Automated)

### One-Command Deployment ⭐ RECOMMENDED

For fresh OpenWrt RISC-V systems:

```bash
# Download and run complete automation
wget https://raw.githubusercontent.com/your-repo/openwrt_obuspa_auto_builder.sh
chmod +x openwrt_obuspa_auto_builder.sh
./openwrt_obuspa_auto_builder.sh
```

**What it does automatically:**
- ✅ Installs all required packages on OpenWrt board
- ✅ Downloads and builds obuspa with compatibility fixes
- ✅ Creates SSL backend compatibility fix
- ✅ Sets up wrapper scripts
- ✅ Tests the installation

### Alternative Automation Scripts

| Script | Use Case | Time |
|--------|----------|------|
| `openwrt_obuspa_auto_builder.sh` | Complete automation from host | 15-20 min |
| `install_obuspa_on_board.sh` | Build directly on OpenWrt board | 10-15 min |
| `quick_deploy_obuspa.sh` | Deploy pre-built binary | 2-3 min |
| `test_obuspa_installation.sh` | Verify installation | 1-2 min |

### Usage After Installation

```bash
ssh root@192.168.4.3
cd /etc/obuspa
/usr/bin/obuspa_fixed -p -v 4 -r your_config.txt -i lo
```

Expected output:
```
INFO: obuspa SSL fix - using default SSL backend
DATABASE_Init: Opening database /tmp/obuspa/usp.db
Attempting to connect to host=your-mqtt-broker.com
Received CONNACK frame from host=your-mqtt-broker.com
```

## 📚 Documentation

- **[Complete Automation Package](COMPLETE_AUTOMATION_PACKAGE.md)** - Overview of all scripts
- **[Automated Scripts Guide](README_AUTOMATED_SCRIPTS.md)** - Detailed usage
- **[OpenWrt Build Guide](COMPLETE_OPENWRT_OBUSPA_BUILD_GUIDE.md)** - Manual instructions

## 🎯 OpenWrt Enhancements

- ✅ **Automated deployment** on OpenWrt RISC-V
- ✅ **SSL backend compatibility** fix for mbedTLS
- ✅ **Library linking** solutions
- ✅ **Package management** automation
- ✅ **Cross-compilation** support
- ✅ **MQTT connectivity** fully tested

## 🔧 Traditional Building

For non-OpenWrt systems:
```bash
git clone https://github.com/BroadbandForum/obuspa.git
cd obuspa
./configure
make
```

## 📞 Support

- Create an issue on GitHub
- Check automation documentation
- Run `./test_obuspa_installation.sh` for diagnostics

## Contributing

Please refer to [CONTRIBUTING.md](CONTRIBUTING.md) for guidance.

## License

BSD 3-Clause License - see [LICENSE](LICENSE) file.
