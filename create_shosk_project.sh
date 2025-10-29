#!/bin/bash
# SHOSK (Self-Healing Operating System Kernel v1.0) Project Generator
# Creates a complete advanced terminal-based self-healing kernel simulator
#
# Developer: Dharan & Project K Team
# A product of Project K - github.com/dharan10
# Date: October 29, 2025

set -euo pipefail

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
PURPLE='\033[0;35m'
CYAN='\033[0;36m'
NC='\033[0m' # No Color

echo -e "${CYAN}===============================================${NC}"
echo -e "${CYAN}SHOSK v1.0 - Self-Healing Kernel Project Setup${NC}"
echo -e "${CYAN}Developer: Dharan & Project K Team${NC}"
echo -e "${CYAN}github.com/dharan10${NC}"
echo -e "${CYAN}===============================================${NC}"

# Check if running as root for certain operations
if [[ $EUID -eq 0 ]]; then
    echo -e "${YELLOW}Warning: Running as root. Some components require root privileges.${NC}"
fi

# Create project directory structure
echo -e "${BLUE}Creating project directory structure...${NC}"

# Main directories
mkdir -p shosk/{bin,collector,predictor,checkpoint,decision,cli,tests,models,logs}
mkdir -p shosk/logs/{collector,predictor,decision,cli}

echo -e "${GREEN}✓ Directory structure created${NC}"

# Create configuration file
echo -e "${BLUE}Creating config.py...${NC}"
cat > shosk/config.py << 'EOF'
"""
SHOSK Configuration Module
Centralized configuration for all SHOSK components
"""

import os
from pathlib import Path

# Base paths
BASE_DIR = Path(__file__).parent.absolute()
LOGS_DIR = BASE_DIR / "logs"
MODELS_DIR = BASE_DIR / "models"
CHECKPOINTS_DIR = BASE_DIR / "checkpoints"

# Ensure directories exist
for dir_path in [LOGS_DIR, MODELS_DIR, CHECKPOINTS_DIR]:
    dir_path.mkdir(exist_ok=True)

# eBPF Collector Configuration
COLLECTOR_CONFIG = {
    "syscall_buffer_size": 1000,
    "max_history_per_pid": 20,
    "collection_interval": 0.1,  # seconds
    "socket_path": "/tmp/shosk_syscalls.sock",
    "log_file": LOGS_DIR / "collector" / "collector.log",
    "monitored_syscalls": [
        "openat", "execve", "chmod", "chown", "unlink", "rmdir",
        "socket", "connect", "bind", "listen", "accept", "sendto",
        "recvfrom", "write", "read", "mmap", "ptrace", "kill"
    ]
}

# AI Predictor Configuration
PREDICTOR_CONFIG = {
    "model_path": MODELS_DIR / "shosk_lstm.onnx",
    "sequence_length": 10,
    "embedding_dim": 64,
    "hidden_dim": 128,
    "num_layers": 2,
    "threshold_malicious": 0.7,
    "batch_size": 32,
    "learning_rate": 0.001,
    "epochs": 50,
    "log_file": LOGS_DIR / "predictor" / "predictor.log",
    "training_data": BASE_DIR / "training_data.json"
}

# CRIU Checkpoint Configuration
CHECKPOINT_CONFIG = {
    "checkpoint_dir": CHECKPOINTS_DIR,
    "max_checkpoints_per_pid": 5,
    "checkpoint_interval": 30,  # seconds
    "criu_binary": "/usr/sbin/criu",
    "log_file": LOGS_DIR / "checkpoint" / "checkpoint.log",
    "dump_options": ["--leave-running", "--log-pid", "--tcp-established"]
}

# Decision Service Configuration
DECISION_CONFIG = {
    "confidence_threshold": 0.8,
    "auto_rollback": True,
    "max_rollback_attempts": 3,
    "rollback_cooldown": 60,  # seconds
    "log_file": LOGS_DIR / "decision" / "decision.log",
    "alert_socket": "/tmp/shosk_alerts.sock"
}

# CLI Configuration
CLI_CONFIG = {
    "prompt": "shosk> ",
    "history_file": BASE_DIR / ".shosk_history",
    "log_file": LOGS_DIR / "cli" / "cli.log",
    "boot_animation_speed": 0.1,
    "colors": {
        "success": "green",
        "warning": "yellow", 
        "error": "red",
        "info": "cyan",
        "prompt": "blue"
    }
}

# System Configuration
SYSTEM_CONFIG = {
    "max_monitored_processes": 100,
    "health_check_interval": 5,  # seconds
    "status_update_interval": 1,  # seconds
    "debug_mode": False,
    "demo_mode": False  # Set to True for safe testing
}

# Logging Configuration
LOGGING_CONFIG = {
    "version": 1,
    "disable_existing_loggers": False,
    "formatters": {
        "standard": {
            "format": "%(asctime)s [%(levelname)s] %(name)s: %(message)s"
        },
        "detailed": {
            "format": "%(asctime)s [%(levelname)s] %(name)s:%(lineno)d: %(message)s"
        }
    },
    "handlers": {
        "default": {
            "level": "INFO",
            "formatter": "standard",
            "class": "logging.StreamHandler",
            "stream": "ext://sys.stdout"
        },
        "file": {
            "level": "DEBUG",
            "formatter": "detailed",
            "class": "logging.FileHandler",
            "filename": LOGS_DIR / "shosk.log",
            "mode": "a"
        }
    },
    "loggers": {
        "": {
            "handlers": ["default", "file"],
            "level": "DEBUG",
            "propagate": False
        }
    }
}
EOF

echo -e "${GREEN}✓ Configuration file created${NC}"

# Create logger module
echo -e "${BLUE}Creating logger.py...${NC}"
cat > shosk/logger.py << 'EOF'
"""
SHOSK Logging Module
Centralized logging for all SHOSK components
"""

import logging
import logging.config
from pathlib import Path
from config import LOGGING_CONFIG, LOGS_DIR

def setup_logger(name: str, component: str = None) -> logging.Logger:
    """
    Setup logger for a specific component
    
    Args:
        name: Logger name (usually __name__)
        component: Component name (collector, predictor, etc.)
    
    Returns:
        Configured logger instance
    """
    # Ensure log directory exists
    if component:
        log_dir = LOGS_DIR / component
        log_dir.mkdir(exist_ok=True)
    
    # Configure logging
    logging.config.dictConfig(LOGGING_CONFIG)
    
    logger = logging.getLogger(name)
    
    # Add component-specific file handler if specified
    if component:
        component_log_file = LOGS_DIR / component / f"{component}.log"
        handler = logging.FileHandler(component_log_file)
        handler.setLevel(logging.DEBUG)
        formatter = logging.Formatter(
            "%(asctime)s [%(levelname)s] %(name)s:%(lineno)d: %(message)s"
        )
        handler.setFormatter(formatter)
        logger.addHandler(handler)
    
    return logger

class ColoredFormatter(logging.Formatter):
    """Colored formatter for console output"""
    
    COLORS = {
        'DEBUG': '\033[36m',    # Cyan
        'INFO': '\033[32m',     # Green
        'WARNING': '\033[33m',  # Yellow
        'ERROR': '\033[31m',    # Red
        'CRITICAL': '\033[35m', # Magenta
    }
    RESET = '\033[0m'
    
    def format(self, record):
        log_color = self.COLORS.get(record.levelname, self.RESET)
        record.levelname = f"{log_color}{record.levelname}{self.RESET}"
        return super().format(record)

def get_colored_logger(name: str) -> logging.Logger:
    """Get logger with colored console output"""
    logger = logging.getLogger(name)
    if not logger.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(ColoredFormatter(
            "%(asctime)s [%(levelname)s] %(name)s: %(message)s"
        ))
        logger.addHandler(handler)
        logger.setLevel(logging.INFO)
    return logger
EOF

echo -e "${GREEN}✓ Logger module created${NC}"

echo -e "${CYAN}SHOSK project structure and core modules created successfully!${NC}"
echo -e "${YELLOW}Next steps:${NC}"
echo -e "1. cd shosk"
echo -e "2. Run additional setup components"
echo -e "3. Install dependencies with setup.sh (to be created)"
echo -e "4. Execute with: sudo ./bin/shosk"
EOF

chmod +x /home/dharan/Desktop/shosk/create_shosk_project.sh