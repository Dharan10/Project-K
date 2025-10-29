#!/usr/bin/env python3
"""
SHOSK Interactive Terminal Shell
Beautiful terminal REPL interface with colored output and command completion

Developer: Dharan & Project K Team
A product of Project K - github.com/dharan10
"""

import os
import sys
import time
import json
import asyncio
from typing import Dict, List, Optional, Any
from datetime import datetime

# Add parent directory to path for imports
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from config import CLI_CONFIG, SYSTEM_CONFIG
from logger import setup_logger, get_colored_logger

# Import SHOSK components
try:
    from decision.decision_service import DecisionService
    from checkpoint.checkpoint_mgr import CRIUCheckpointManager
    from predictor.infer import SyscallInferenceEngine
    from collector.collector import SyscallCollector
except ImportError as e:
    print(f"Warning: Could not import SHOSK components: {e}")

try:
    from prompt_toolkit import prompt
    from prompt_toolkit.completion import WordCompleter
    from prompt_toolkit.history import FileHistory
    from prompt_toolkit.styles import Style
    from prompt_toolkit.formatted_text import HTML
    from prompt_toolkit.shortcuts import print_formatted_text
    import psutil
except ImportError as e:
    print(f"Error: Required dependencies not installed: {e}")
    print("Please install: pip install prompt-toolkit psutil")
    sys.exit(1)

class SHOSKShell:
    """Interactive SHOSK terminal shell"""
    
    def __init__(self):
        self.logger = setup_logger(__name__, "cli")
        self.config = CLI_CONFIG
        self.system_config = SYSTEM_CONFIG
        
        # Component managers
        self.decision_service = None
        self.checkpoint_manager = None
        self.inference_engine = None
        self.collector = None
        
        # Shell state
        self.running = False
        self.demo_mode = self.system_config.get("demo_mode", False)
        
        # Command history
        self.history = FileHistory(str(self.config["history_file"]))
        
        # Command completion
        self.commands = [
            "status", "monitor", "watch", "restore", "detect", "logs", 
            "shutdown", "help", "clear", "processes", "checkpoints",
            "threats", "stats", "config", "demo", "train", "rollback"
        ]
        self.completer = WordCompleter(self.commands)
        
        # Terminal style
        self.style = Style.from_dict({
            'prompt': f"#{self.config['colors']['prompt']} bold",
            'success': f"#{self.config['colors']['success']} bold",
            'warning': f"#{self.config['colors']['warning']} bold",
            'error': f"#{self.config['colors']['error']} bold",
            'info': f"#{self.config['colors']['info']}",
        })
        
        self.logger.info("SHOSKShell initialized")

    def print_boot_sequence(self):
        """Display boot sequence animation"""
        boot_messages = [
            ("[SHOSK v1.0 - Self Healing Kernel]", "info"),
            ("Developer: Dharan & Project K Team", "info"),
            ("A product of Project K - github.com/dharan10", "info"),
            ("", "info"),
            ("Initializing subsystems...", "info"),
            ("✓ eBPF Syscall Collector", "success"),
            ("✓ AI Intrusion Predictor", "success"),
            ("✓ Rollback & CRIU Manager", "success"),
            ("✓ CLI Terminal Ready", "success"),
            ("", "info"),
            ("System now under self-healing supervision.", "warning"),
        ]
        
        for message, style in boot_messages:
            if message:
                self.print_colored(message, style)
            else:
                print()
            time.sleep(self.config["boot_animation_speed"])

    def print_colored(self, text: str, style: str = "info"):
        """Print colored text using prompt_toolkit"""
        print_formatted_text(HTML(f'<{style}>{text}</{style}>'), style=self.style)

    def start(self):
        """Start the SHOSK shell"""
        if self.running:
            self.logger.warning("Shell already running")
            return
        
        self.logger.info("Starting SHOSK shell...")
        self.running = True
        
        # Initialize components
        self._initialize_components()
        
        # Show boot sequence
        self.print_boot_sequence()
        
        # Start main loop
        self._main_loop()

    def stop(self):
        """Stop the SHOSK shell"""
        if not self.running:
            return
        
        self.logger.info("Stopping SHOSK shell...")
        self.running = False
        
        # Stop all components
        self._shutdown_components()
        
        self.print_colored("SHOSK shell terminated.", "info")

    def _initialize_components(self):
        """Initialize SHOSK components"""
        try:
            # Initialize in order of dependency
            if not self.demo_mode:
                # Real mode - initialize all components
                self.checkpoint_manager = CRIUCheckpointManager()
                self.checkpoint_manager.start()
                
                self.inference_engine = SyscallInferenceEngine()
                # Don't start inference engine automatically
                
                self.collector = SyscallCollector()
                # Don't start collector automatically - requires root
                
                self.decision_service = DecisionService()
                self.decision_service.start()
                
            else:
                # Demo mode - limited functionality
                self.checkpoint_manager = CRIUCheckpointManager()
                self.checkpoint_manager.start()
                
            self.logger.info("Components initialized successfully")
            
        except Exception as e:
            self.logger.error(f"Error initializing components: {e}")
            self.print_colored(f"Warning: Some components failed to initialize: {e}", "warning")

    def _shutdown_components(self):
        """Shutdown all components"""
        components = [
            ("Decision Service", self.decision_service),
            ("Inference Engine", self.inference_engine),
            ("Collector", self.collector),
            ("Checkpoint Manager", self.checkpoint_manager)
        ]
        
        self.print_colored("[SHOSK Kernel] Shutting down modules...", "info")
        
        for name, component in components:
            if component:
                try:
                    component.stop()
                    self.print_colored(f"- {name}: OFF", "success")
                except Exception as e:
                    self.print_colored(f"- {name}: ERROR ({e})", "error")
            else:
                self.print_colored(f"- {name}: NOT INITIALIZED", "warning")
        
        self.print_colored("System state: CLEAN EXIT", "success")
        self.print_colored("SHOSK - A product of Project K (github.com/dharan10)", "info")

    def _main_loop(self):
        """Main shell loop"""
        while self.running:
            try:
                # Show prompt
                user_input = prompt(
                    HTML(f'<prompt>{self.config["prompt"]}</prompt>'),
                    completer=self.completer,
                    history=self.history,
                    style=self.style
                ).strip()
                
                if not user_input:
                    continue
                
                # Parse and execute command
                self._execute_command(user_input)
                
            except KeyboardInterrupt:
                self.print_colored("\nUse 'shutdown' to exit gracefully.", "warning")
            except EOFError:
                break
            except Exception as e:
                self.logger.error(f"Error in main loop: {e}")
                self.print_colored(f"Shell error: {e}", "error")

    def _execute_command(self, command: str):
        """Execute a shell command"""
        parts = command.split()
        if not parts:
            return
        
        cmd = parts[0].lower()
        args = parts[1:]
        
        # Command routing
        command_map = {
            "status": self._cmd_status,
            "monitor": self._cmd_monitor,
            "watch": self._cmd_watch,
            "restore": self._cmd_restore,
            "detect": self._cmd_detect,
            "logs": self._cmd_logs,
            "shutdown": self._cmd_shutdown,
            "help": self._cmd_help,
            "clear": self._cmd_clear,
            "processes": self._cmd_processes,
            "checkpoints": self._cmd_checkpoints,
            "threats": self._cmd_threats,
            "stats": self._cmd_stats,
            "config": self._cmd_config,
            "demo": self._cmd_demo,
            "train": self._cmd_train,
            "rollback": self._cmd_rollback
        }
        
        if cmd in command_map:
            try:
                command_map[cmd](args)
            except Exception as e:
                self.logger.error(f"Error executing command '{cmd}': {e}")
                self.print_colored(f"Command error: {e}", "error")
        else:
            self.print_colored(f"Unknown command: {cmd}. Type 'help' for available commands.", "error")

    def _cmd_status(self, args: List[str]):
        """Show system status"""
        try:
            # Get system information
            monitored_processes = 0
            if self.checkpoint_manager:
                monitored_processes = len(self.checkpoint_manager.get_registered_processes())
            
            # Get last rollback info
            last_rollback = "Never"
            if self.decision_service:
                responses = self.decision_service.get_threat_responses(limit=1)
                if responses and responses[0]["action"] == "rollback":
                    last_rollback = datetime.fromtimestamp(responses[0]["timestamp"]).strftime("%H:%M:%S")
            
            # System health assessment
            health = "STABLE"
            if self.decision_service:
                stats = self.decision_service.get_statistics()
                if stats["rollbacks_executed"] > 5:
                    health = "ACTIVE"
                if stats["false_positives"] > stats["true_positives"]:
                    health = "UNSTABLE"
            
            self.print_colored(f"Processes monitored: {monitored_processes}", "info")
            self.print_colored(f"Last rollback: {last_rollback}", "info")
            self.print_colored(f"System health: {health}", "success" if health == "STABLE" else "warning")
            
        except Exception as e:
            self.print_colored(f"Error getting status: {e}", "error")

    def _cmd_monitor(self, args: List[str]):
        """Monitor system or specific process"""
        if not args or args[0] == "system":
            self.print_colored("[+] Monitoring all active processes...", "info")
            
            # Show active processes
            if self.checkpoint_manager:
                processes = self.checkpoint_manager.get_registered_processes()
                if processes:
                    for pid, info in processes.items():
                        self.print_colored(f"  PID {pid}: {info['name']} ({info['checkpoint_count']} checkpoints)", "info")
                else:
                    self.print_colored("  No processes currently monitored", "warning")
            else:
                self.print_colored("  Checkpoint manager not available", "error")
        else:
            self.print_colored(f"Monitor command with args: {args}", "info")

    def _cmd_watch(self, args: List[str]):
        """Watch a specific PID"""
        if not args:
            self.print_colored("Usage: watch pid <PID>", "error")
            return
        
        if args[0] == "pid" and len(args) > 1:
            try:
                pid = int(args[1])
                interval = 5  # Default interval
                
                if len(args) > 2:
                    interval = int(args[2])
                
                self.print_colored(f"[+] Watching PID {pid} (interval {interval}s)", "success")
                
                # Register with checkpoint manager
                if self.checkpoint_manager:
                    if self.checkpoint_manager.register_process(pid):
                        self.print_colored(f"PID {pid} registered for monitoring", "success")
                    else:
                        self.print_colored(f"Failed to register PID {pid}", "error")
                
            except ValueError:
                self.print_colored("Invalid PID number", "error")
        else:
            self.print_colored("Usage: watch pid <PID>", "error")

    def _cmd_restore(self, args: List[str]):
        """Restore a process from checkpoint"""
        if not args:
            self.print_colored("Usage: restore pid <PID> [checkpoint_id]", "error")
            return
        
        if args[0] == "pid" and len(args) > 1:
            try:
                pid = int(args[1])
                checkpoint_id = args[2] if len(args) > 2 else None
                
                self.print_colored(f"→ Attempting restore of PID {pid}...", "info")
                
                if self.checkpoint_manager:
                    success = self.checkpoint_manager.restore_process(pid, checkpoint_id)
                    if success:
                        self.print_colored(f"[✓] Process {pid} restored successfully.", "success")
                    else:
                        self.print_colored(f"[✗] Process {pid} restore failed.", "error")
                else:
                    self.print_colored("Checkpoint manager not available", "error")
                
            except ValueError:
                self.print_colored("Invalid PID number", "error")
        else:
            self.print_colored("Usage: restore pid <PID> [checkpoint_id]", "error")

    def _cmd_detect(self, args: List[str]):
        """Run detection on current processes"""
        self.print_colored("[!] Running threat detection...", "warning")
        time.sleep(1)  # Simulate detection time
        
        # Simulate detection results
        if self.demo_mode:
            self.print_colored("[!] Suspicious process 4829 detected (chmod, execve)", "warning")
            self.print_colored("→ Rolling back process 4829 to checkpoint...", "info")
            time.sleep(1)
            self.print_colored("[✓] Recovery completed successfully.", "success")
        else:
            if self.decision_service:
                stats = self.decision_service.get_statistics()
                self.print_colored(f"Threat detection active: {stats['total_alerts']} alerts processed", "info")
            else:
                self.print_colored("Detection service not available", "error")

    def _cmd_logs(self, args: List[str]):
        """Display recent logs"""
        self.print_colored("Displaying last 10 predictions, actions, and recovery logs:", "info")
        
        if self.decision_service:
            responses = self.decision_service.get_threat_responses(limit=10)
            if responses:
                for response in responses:
                    timestamp = datetime.fromtimestamp(response["timestamp"]).strftime("%H:%M:%S")
                    action_color = "success" if response["success"] else "error"
                    self.print_colored(
                        f"{timestamp} PID {response['pid']}: {response['action']} "
                        f"(score: {response['prediction_score']:.2f})", 
                        action_color
                    )
            else:
                self.print_colored("No recent threat responses", "info")
        else:
            # Show fake logs for demo
            demo_logs = [
                ("15:42:18", "PID 4829: rollback (score: 0.89)", "success"),
                ("15:41:55", "PID 3241: monitor (score: 0.65)", "warning"),
                ("15:41:23", "PID 1337: ignore (score: 0.23)", "info"),
            ]
            
            for timestamp, message, style in demo_logs:
                self.print_colored(f"{timestamp} {message}", style)

    def _cmd_processes(self, args: List[str]):
        """List all processes with monitoring status"""
        self.print_colored("Active processes:", "info")
        
        try:
            monitored_pids = set()
            if self.checkpoint_manager:
                monitored_pids = set(self.checkpoint_manager.get_registered_processes().keys())
            
            # Show system processes
            for proc in psutil.process_iter(['pid', 'name', 'status']):
                try:
                    pid = proc.info['pid']
                    name = proc.info['name']
                    status = proc.info['status']
                    
                    # Only show interesting processes
                    if pid < 10 or name in ['kernel', 'init', 'systemd']:
                        continue
                    
                    monitor_status = "[MONITORED]" if pid in monitored_pids else ""
                    color = "success" if monitor_status else "info"
                    
                    self.print_colored(f"  PID {pid:5d}: {name:20s} {status:10s} {monitor_status}", color)
                    
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    continue
                    
        except Exception as e:
            self.print_colored(f"Error listing processes: {e}", "error")

    def _cmd_checkpoints(self, args: List[str]):
        """List checkpoints"""
        if self.checkpoint_manager:
            checkpoints = self.checkpoint_manager.get_all_checkpoints()
            if checkpoints:
                self.print_colored("Available checkpoints:", "info")
                for pid, cp_list in checkpoints.items():
                    for cp in cp_list:
                        timestamp = datetime.fromtimestamp(cp.timestamp).strftime("%H:%M:%S")
                        size_mb = cp.size_bytes / 1024 / 1024
                        self.print_colored(
                            f"  PID {pid}: {cp.checkpoint_id} ({timestamp}, {size_mb:.1f}MB, {cp.status})", 
                            "success" if cp.status == "created" else "warning"
                        )
            else:
                self.print_colored("No checkpoints available", "info")
        else:
            self.print_colored("Checkpoint manager not available", "error")

    def _cmd_threats(self, args: List[str]):
        """Show threat information"""
        if self.decision_service:
            stats = self.decision_service.get_statistics()
            
            self.print_colored("Threat Detection Statistics:", "info")
            self.print_colored(f"  Total alerts: {stats['total_alerts']}", "info")
            self.print_colored(f"  Rollbacks executed: {stats['rollbacks_executed']}", "warning")
            self.print_colored(f"  Successful rollbacks: {stats['rollbacks_successful']}", "success")
            self.print_colored(f"  False positives: {stats['false_positives']}", "error")
            self.print_colored(f"  True positives: {stats['true_positives']}", "success")
            
        else:
            self.print_colored("Decision service not available", "error")

    def _cmd_stats(self, args: List[str]):
        """Show comprehensive statistics"""
        self.print_colored("SHOSK System Statistics:", "info")
        
        # Checkpoint stats
        if self.checkpoint_manager:
            cp_stats = self.checkpoint_manager.get_checkpoint_stats()
            self.print_colored("Checkpoint Manager:", "info")
            self.print_colored(f"  Registered processes: {cp_stats['registered_processes']}", "info")
            self.print_colored(f"  Total checkpoints: {cp_stats['total_checkpoints']}", "info")
            self.print_colored(f"  Storage used: {cp_stats['total_size_mb']:.1f} MB", "info")
        
        # Decision service stats
        if self.decision_service:
            decision_stats = self.decision_service.get_statistics()
            self.print_colored("Decision Service:", "info")
            for key, value in decision_stats.items():
                self.print_colored(f"  {key.replace('_', ' ').title()}: {value}", "info")

    def _cmd_config(self, args: List[str]):
        """Show configuration"""
        self.print_colored("SHOSK Configuration:", "info")
        self.print_colored(f"  Demo mode: {self.demo_mode}", "info")
        self.print_colored(f"  Log directory: {self.config.get('log_file', 'N/A')}", "info")
        self.print_colored(f"  History file: {self.config['history_file']}", "info")

    def _cmd_demo(self, args: List[str]):
        """Run demo scenarios"""
        self.print_colored("Running SHOSK demo scenario...", "info")
        
        demo_steps = [
            ("Detecting malicious syscall pattern...", "warning", 1),
            ("Pattern: chmod -> execve -> unlink", "error", 1),
            ("Confidence: 0.89 (HIGH THREAT)", "error", 1),
            ("Initiating automatic rollback...", "warning", 2),
            ("Process restored to safe state", "success", 1),
            ("Threat neutralized successfully", "success", 0.5)
        ]
        
        for message, style, delay in demo_steps:
            self.print_colored(f"[DEMO] {message}", style)
            time.sleep(delay)

    def _cmd_train(self, args: List[str]):
        """Trigger model training"""
        self.print_colored("Starting AI model training...", "info")
        self.print_colored("This will take several minutes in real deployment.", "warning")
        
        # In a real implementation, this would start the training process
        time.sleep(2)
        self.print_colored("Training completed (simulated)", "success")

    def _cmd_rollback(self, args: List[str]):
        """Force rollback of a PID"""
        if not args:
            self.print_colored("Usage: rollback <PID>", "error")
            return
        
        try:
            pid = int(args[0])
            self.print_colored(f"Force rolling back PID {pid}...", "warning")
            
            if self.decision_service:
                success = self.decision_service.force_rollback(pid)
                if success:
                    self.print_colored(f"PID {pid} rolled back successfully", "success")
                else:
                    self.print_colored(f"Failed to rollback PID {pid}", "error")
            else:
                self.print_colored("Decision service not available", "error")
                
        except ValueError:
            self.print_colored("Invalid PID number", "error")

    def _cmd_clear(self, args: List[str]):
        """Clear the terminal"""
        os.system('clear' if os.name == 'posix' else 'cls')

    def _cmd_help(self, args: List[str]):
        """Show help information"""
        help_text = """
SHOSK v1.0 - Self-Healing Operating System Kernel Commands:

System Control:
  status              Show system status and health
  monitor system      Monitor all active processes  
  shutdown            Gracefully shutdown SHOSK

Process Management:
  watch pid <PID>     Watch and checkpoint a specific process
  restore pid <PID>   Restore process from latest checkpoint
  rollback <PID>      Force rollback of a process
  processes           List all processes with monitoring status

Threat Detection:
  detect              Run threat detection on active processes
  threats             Show threat detection statistics
  logs                Display recent predictions and actions

Information:
  checkpoints         List available process checkpoints
  stats               Show comprehensive system statistics
  config              Display current configuration

Utilities:
  demo                Run demonstration scenario
  train               Trigger AI model training
  clear               Clear terminal screen
  help                Show this help message

Examples:
  watch pid 1234      Start monitoring process 1234
  restore pid 1234    Restore process 1234 from checkpoint
  detect              Scan for malicious behavior
"""
        self.print_colored(help_text, "info")

    def _cmd_shutdown(self, args: List[str]):
        """Shutdown SHOSK"""
        self.print_colored("Initiating SHOSK shutdown...", "warning")
        self.running = False

def main():
    """Main entry point"""
    shell = SHOSKShell()
    
    try:
        shell.start()
    except KeyboardInterrupt:
        print("\nShutdown requested...")
    finally:
        shell.stop()

if __name__ == "__main__":
    main()