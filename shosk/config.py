"""
SHOSK Configuration Module
Centralized configuration for all SHOSK components

Developer: Dharan & Project K Team
A product of Project K - github.com/dharan10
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
