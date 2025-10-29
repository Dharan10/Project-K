#!/bin/bash
# SHOSK v1.0 Setup Script
# Installs dependencies and configures the system for SHOSK
#
# Developer: Dharan & Project K Team
# A product of Project K - github.com/dharan10

set -euo pipefail

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

echo -e "${BLUE}============================================${NC}"
echo -e "${BLUE}SHOSK v1.0 - Installation Script${NC}"
echo -e "${BLUE}Developer: Dharan & Project K Team${NC}"
echo -e "${BLUE}github.com/dharan10${NC}"
echo -e "${BLUE}============================================${NC}"

# Check if running as root
if [[ $EUID -eq 0 ]]; then
    echo -e "${YELLOW}Warning: Running as root${NC}"
    SUDO=""
else
    SUDO="sudo"
fi

# Detect OS
if [[ "$OSTYPE" == "linux-gnu"* ]]; then
    echo -e "${GREEN}✓ Linux detected${NC}"
    
    # Detect distribution
    if command -v apt-get &> /dev/null; then
        DISTRO="debian"
        PKG_MGR="apt-get"
    elif command -v yum &> /dev/null; then
        DISTRO="rhel"
        PKG_MGR="yum"
    elif command -v pacman &> /dev/null; then
        DISTRO="arch"
        PKG_MGR="pacman"
    else
        echo -e "${RED}Unsupported Linux distribution${NC}"
        exit 1
    fi
else
    echo -e "${RED}Error: SHOSK requires Linux${NC}"
    exit 1
fi

echo -e "${BLUE}Installing system dependencies...${NC}"

# Install system packages based on distribution
case $DISTRO in
    "debian")
        $SUDO apt-get update
        $SUDO apt-get install -y \
            python3 \
            python3-pip \
            python3-venv \
            python3-dev \
            build-essential \
            linux-headers-$(uname -r) \
            libbcc-dev \
            criu \
            git \
            curl \
            cmake
        ;;
    "rhel")
        $SUDO yum install -y \
            python3 \
            python3-pip \
            python3-devel \
            gcc \
            gcc-c++ \
            kernel-devel \
            bcc-tools \
            bcc-devel \
            criu \
            git \
            curl \
            cmake
        ;;
    "arch")
        $SUDO pacman -Sy --noconfirm \
            python \
            python-pip \
            base-devel \
            linux-headers \
            bcc \
            criu \
            git \
            curl \
            cmake
        ;;
esac

echo -e "${GREEN}✓ System dependencies installed${NC}"

# Create virtual environment
echo -e "${BLUE}Setting up Python virtual environment...${NC}"
python3 -m venv venv
source venv/bin/activate

# Upgrade pip
pip install --upgrade pip

# Install Python dependencies
echo -e "${BLUE}Installing Python dependencies...${NC}"
pip install -r requirements.txt

echo -e "${GREEN}✓ Python dependencies installed${NC}"

# Set up permissions
echo -e "${BLUE}Setting up permissions...${NC}"
chmod +x bin/shosk

# Create necessary directories
mkdir -p logs/{collector,predictor,decision,cli}
mkdir -p models
mkdir -p checkpoints

echo -e "${GREEN}✓ Directory structure created${NC}"

# Check CRIU installation
echo -e "${BLUE}Checking CRIU installation...${NC}"
if command -v criu &> /dev/null; then
    echo -e "${GREEN}✓ CRIU found: $(criu --version)${NC}"
else
    echo -e "${YELLOW}⚠ CRIU not found in PATH${NC}"
    echo -e "${YELLOW}  Some features may be limited${NC}"
fi

# Check eBPF support
echo -e "${BLUE}Checking eBPF support...${NC}"
if [[ -d /sys/fs/bpf ]]; then
    echo -e "${GREEN}✓ eBPF filesystem mounted${NC}"
else
    echo -e "${YELLOW}⚠ eBPF filesystem not mounted${NC}"
    echo -e "${YELLOW}  Try: sudo mount -t bpf bpf /sys/fs/bpf${NC}"
fi

# Train initial AI model
echo -e "${BLUE}Training initial AI model...${NC}"
python3 -c "
import sys
sys.path.append('.')
from predictor.train import main
main()
" 2>/dev/null || echo -e "${YELLOW}⚠ AI model training skipped (will be done on first run)${NC}"

echo -e "${GREEN}============================================${NC}"
echo -e "${GREEN}SHOSK v1.0 Installation Complete!${NC}"
echo -e "${GREEN}============================================${NC}"

echo -e "${BLUE}Quick Start:${NC}"
echo -e "1. Activate virtual environment: ${YELLOW}source venv/bin/activate${NC}"
echo -e "2. Run in demo mode: ${YELLOW}./bin/shosk --demo${NC}"
echo -e "3. Run with full features: ${YELLOW}sudo ./bin/shosk${NC}"
echo -e "4. Train AI model: ${YELLOW}./bin/shosk --train${NC}"

echo -e "${BLUE}Documentation:${NC}"
echo -e "• README.md - Complete usage guide"
echo -e "• config.py - Configuration settings"
echo -e "• logs/ - System logs and debugging"

echo -e "${YELLOW}Note: Full functionality requires root privileges${NC}"
echo -e "${YELLOW}Use --demo flag for safe testing without root${NC}"