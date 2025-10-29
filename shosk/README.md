# SHOSK v1.0 - Self-Healing Operating System Kernel

![SHOSK Logo](https://via.placeholder.com/800x200/1e3a8a/ffffff?text=SHOSK+v1.0+-+Self-Healing+Kernel)

**Developer:** Dharan & Project K Team  
**Repository:** [github.com/dharan10](https://github.com/dharan10)  
**A product of Project K**

**SHOSK (Self-Healing Operating System Kernel)** is an advanced terminal-based self-healing kernel simulator that monitors system calls, predicts malicious activity using AI, and performs automatic process rollback to previous checkpoints.

## 🌟 Features

### Core Capabilities
- **Real-time eBPF Syscall Monitoring** - Traces system calls using Berkeley Packet Filter
- **AI-Powered Threat Detection** - LSTM neural network for malicious behavior prediction
- **Automatic Process Rollback** - CRIU-based checkpoint and restore functionality
- **Interactive Terminal Interface** - Beautiful CLI with colored output and auto-completion
- **Self-Healing Architecture** - Autonomous threat response and system recovery

### Key Components
- **Syscall Collector** - eBPF-based real-time system call monitoring
- **AI Predictor** - PyTorch LSTM model with ONNX inference engine
- **Checkpoint Manager** - CRIU integration for process state management
- **Decision Service** - Intelligent threat response coordination
- **Interactive Shell** - Terminal REPL with comprehensive command set

## 🚀 Quick Start

### Installation

1. **Clone and setup:**
```bash
cd shosk/
chmod +x setup.sh
./setup.sh
```

2. **Activate environment:**
```bash
source venv/bin/activate
```

3. **Make executable:**
```bash
chmod +x bin/shosk
```

### Running SHOSK

#### Demo Mode (Safe Testing)
```bash
./bin/shosk --demo
```

#### Production Mode (Requires Root)
```bash
sudo ./bin/shosk
```

#### Train AI Model
```bash
./bin/shosk --train
```

## 🎮 Interactive Commands

Once SHOSK is running, you'll see the interactive prompt:

```
[SHOSK v1.0 - Self Healing Kernel]
Initializing subsystems...
✓ eBPF Syscall Collector
✓ AI Intrusion Predictor  
✓ Rollback & CRIU Manager
✓ CLI Terminal Ready

System now under self-healing supervision.
shosk> _
```

### Available Commands

#### System Control
- `status` - Show system status and health
- `monitor system` - Monitor all active processes
- `shutdown` - Gracefully shutdown SHOSK

#### Process Management
- `watch pid <PID>` - Watch and checkpoint a specific process
- `restore pid <PID>` - Restore process from latest checkpoint
- `rollback <PID>` - Force rollback of a process
- `processes` - List all processes with monitoring status

#### Threat Detection
- `detect` - Run threat detection on active processes
- `threats` - Show threat detection statistics
- `logs` - Display recent predictions and actions

#### Information & Utilities
- `checkpoints` - List available process checkpoints
- `stats` - Show comprehensive system statistics
- `config` - Display current configuration
- `demo` - Run demonstration scenario
- `help` - Show complete command reference

### Example Session

```bash
shosk> status
Processes monitored: 3
Last rollback: PID 4829 @ 15:42:18
System health: STABLE

shosk> watch pid 1234
[+] Watching PID 1234 (interval 5s)
PID 1234 registered for monitoring

shosk> detect
[!] Suspicious process 4829 detected (chmod, execve)
→ Rolling back process 4829 to checkpoint...
[✓] Recovery completed successfully.

shosk> restore pid 1234
→ Attempting restore...
[✓] Process 1234 restored successfully.
```

## 🏗️ Architecture

### Component Overview

```
┌─────────────────┐    ┌─────────────────┐    ┌─────────────────┐
│  eBPF Collector │────│  AI Predictor   │────│ Decision Service│
│  (Real-time     │    │  (LSTM+ONNX)    │    │ (Auto Response) │
│   Syscalls)     │    │                 │    │                 │
└─────────────────┘    └─────────────────┘    └─────────────────┘
         │                        │                        │
         └────────────────────────┼────────────────────────┘
                                  │
                    ┌─────────────────┐
                    │ Checkpoint Mgr  │
                    │ (CRIU Restore)  │
                    └─────────────────┘
                              │
                    ┌─────────────────┐
                    │ Interactive CLI │
                    │ (Terminal UI)   │
                    └─────────────────┘
```

### Data Flow

1. **Collection** - eBPF collector monitors syscalls in real-time
2. **Analysis** - AI predictor analyzes syscall sequences for threats
3. **Decision** - Decision service evaluates threat levels and responses
4. **Action** - Checkpoint manager performs rollback if needed
5. **Interface** - CLI provides human oversight and manual control

## 🔧 Configuration

### System Settings

Edit `config.py` to customize:

```python
# eBPF Collection
COLLECTOR_CONFIG = {
    "syscall_buffer_size": 1000,
    "monitored_syscalls": ["openat", "execve", "chmod", ...],
    "collection_interval": 0.1
}

# AI Prediction  
PREDICTOR_CONFIG = {
    "threshold_malicious": 0.7,
    "sequence_length": 10,
    "confidence_threshold": 0.8
}

# CRIU Checkpointing
CHECKPOINT_CONFIG = {
    "checkpoint_interval": 30,
    "max_checkpoints_per_pid": 5
}
```

### Demo Mode vs Production

- **Demo Mode** (`--demo`) - Safe testing without real syscall monitoring
- **Production Mode** - Full eBPF monitoring (requires root privileges)

## 🧠 AI Model Training

SHOSK uses an LSTM neural network to detect malicious syscall patterns:

### Automatic Training
```bash
./bin/shosk --train
```

### Manual Training
```python
from predictor.train import SyscallPredictor

predictor = SyscallPredictor()
sequences, labels = predictor.generate_synthetic_data(10000)
predictor.train(sequences, labels)
predictor.export_to_onnx()
```

### Model Architecture
- **Input**: Sequences of encoded syscall names
- **Embedding**: 64-dimensional syscall embeddings
- **LSTM**: 2-layer LSTM with 128 hidden units
- **Output**: Binary classification (benign/malicious)

## 🛡️ Security Features

### Threat Detection Patterns
- **Privilege Escalation** - `chmod` → `execve` sequences
- **Process Injection** - `ptrace` → `write` patterns
- **Data Exfiltration** - `read` → `socket` → `sendto` chains
- **File Destruction** - Repeated `unlink`/`rmdir` operations

### Response Actions
- **Monitor** - Enhanced surveillance for suspicious processes
- **Rollback** - Automatic restore to previous checkpoint
- **Alert** - Notification and logging of threats

## 📋 Requirements

### System Requirements
- **OS**: Linux (Ubuntu 20.04+, Debian 11+, RHEL/CentOS 8+)
- **Kernel**: Linux 4.15+ with eBPF support
- **RAM**: 4GB minimum, 8GB recommended
- **Storage**: 2GB for installation + checkpoint storage

### Dependencies
- **Python**: 3.8+
- **CRIU**: 3.15+ (checkpoint/restore)
- **BCC**: 0.25+ (eBPF framework)
- **Root Access**: Required for full functionality

### Python Packages
```
torch>=2.0.0
onnxruntime>=1.16.0
psutil>=5.9.0
prompt-toolkit>=3.0.39
bcc>=0.25.0
scikit-learn>=1.3.0
numpy>=1.21.0
```

## 🚨 Safety & Limitations

### Safety Considerations
- **Demo Mode First** - Always test in demo mode before production use
- **Backup Critical Data** - Process rollback may cause data loss
- **Root Privileges** - Required for eBPF and CRIU operations
- **System Impact** - May affect system performance during monitoring

### Known Limitations
- **Linux Only** - eBPF and CRIU are Linux-specific
- **Root Required** - Many features need elevated privileges  
- **False Positives** - AI model may flag legitimate activity
- **Resource Usage** - Continuous monitoring consumes CPU/memory

## 🔍 Troubleshooting

### Common Issues

#### Permission Denied
```bash
# Solution: Run with sudo or use demo mode
sudo ./bin/shosk
# OR
./bin/shosk --demo
```

#### CRIU Not Found
```bash
# Ubuntu/Debian
sudo apt-get install criu

# RHEL/CentOS
sudo yum install criu

# Arch Linux
sudo pacman -S criu
```

#### eBPF Errors
```bash
# Mount eBPF filesystem
sudo mount -t bpf bpf /sys/fs/bpf

# Install BCC
sudo apt-get install bcc-tools python3-bcc
```

#### AI Model Missing
```bash
# Train new model
./bin/shosk --train
```

### Debug Mode
```bash
./bin/shosk --debug --demo
```

## 📚 Advanced Usage

### Monitoring Specific Processes
```bash
shosk> watch pid 1234
shosk> checkpoints
shosk> restore pid 1234 checkpoint_1635789123
```

### Threat Analysis
```bash
shosk> threats
shosk> logs
shosk> stats
```

### Manual Intervention
```bash
shosk> rollback 1234
shosk> detect
```

## 🤝 Contributing

### Development Setup
```bash
git clone <repository>
cd shosk/
./setup.sh
source venv/bin/activate
pip install -e .
```

### Running Tests
```bash
python -m pytest tests/
```

### Code Style
```bash
black .
flake8 .
```

## 📄 License

This project is licensed under the MIT License - see the LICENSE file for details.

## ⚖️ Disclaimer

SHOSK is an experimental security tool for research and educational purposes. Use in production environments at your own risk. The authors are not responsible for any system damage, data loss, or security incidents resulting from the use of this software.

## 📞 Support

- **Documentation**: This README and inline code comments
- **Issues**: GitHub Issues for bug reports and feature requests
- **Security**: Report security issues privately

---

**SHOSK v1.0** - Protecting systems through intelligent self-healing 🛡️🤖

**Developer:** Dharan & Project K Team  
**Repository:** [github.com/dharan10](https://github.com/dharan10)  
*A product of Project K - Built with ❤️ for the cybersecurity community*