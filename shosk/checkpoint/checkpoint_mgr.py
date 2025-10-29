#!/usr/bin/env python3
"""
SHOSK CRIU Checkpoint Manager
Process checkpointing and restoration using CRIU (Checkpoint/Restore In Userspace)

Developer: Dharan & Project K Team
A product of Project K - github.com/dharan10
"""

import os
import sys
import json
import time
import subprocess
import threading
import shutil
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from dataclasses import dataclass, asdict
from datetime import datetime

# Add parent directory to path for imports
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from config import CHECKPOINT_CONFIG, SYSTEM_CONFIG
from logger import setup_logger

try:
    import psutil
except ImportError as e:
    print(f"Error: psutil not installed: {e}")
    print("Please install: pip install psutil")
    sys.exit(1)

@dataclass
class CheckpointInfo:
    """Information about a process checkpoint"""
    pid: int
    checkpoint_id: str
    timestamp: float
    checkpoint_dir: Path
    process_name: str
    cmdline: str
    working_dir: str
    size_bytes: int
    status: str  # "created", "failed", "restored", "deleted"
    metadata: Dict

class CRIUCheckpointManager:
    """Manager for CRIU process checkpointing and restoration"""
    
    def __init__(self):
        self.logger = setup_logger(__name__, "checkpoint")
        self.config = CHECKPOINT_CONFIG
        self.system_config = SYSTEM_CONFIG
        
        # Initialize checkpoint directory
        self.base_checkpoint_dir = Path(self.config["checkpoint_dir"])
        self.base_checkpoint_dir.mkdir(parents=True, exist_ok=True)
        
        # Process tracking
        self.checkpoints: Dict[int, List[CheckpointInfo]] = {}  # PID -> List of checkpoints
        self.active_processes: Dict[int, Dict] = {}  # PID -> process info
        self.restore_history: List[Dict] = []
        
        # Control
        self.running = False
        self.checkpoint_thread = None
        
        # Verify CRIU installation
        self._verify_criu()
        
        self.logger.info("CRIUCheckpointManager initialized")

    def _verify_criu(self):
        """Verify CRIU installation and capabilities"""
        criu_path = self.config["criu_binary"]
        
        if not os.path.exists(criu_path):
            self.logger.error(f"CRIU binary not found at {criu_path}")
            if self.system_config["demo_mode"]:
                self.logger.warning("Running in demo mode - CRIU operations will be simulated")
                return
            else:
                raise FileNotFoundError(f"CRIU not installed at {criu_path}")
        
        try:
            # Test CRIU version
            result = subprocess.run([criu_path, "--version"], 
                                  capture_output=True, text=True, timeout=10)
            if result.returncode == 0:
                self.logger.info(f"CRIU version: {result.stdout.strip()}")
            else:
                self.logger.warning(f"CRIU version check failed: {result.stderr}")
        except Exception as e:
            self.logger.error(f"Error checking CRIU: {e}")
            if not self.system_config["demo_mode"]:
                raise

    def start(self):
        """Start the checkpoint manager"""
        if self.running:
            self.logger.warning("Checkpoint manager already running")
            return
        
        self.logger.info("Starting CRIU checkpoint manager...")
        self.running = True
        
        # Start periodic checkpointing thread
        self.checkpoint_thread = threading.Thread(target=self._checkpoint_loop)
        self.checkpoint_thread.daemon = True
        self.checkpoint_thread.start()
        
        self.logger.info("Checkpoint manager started successfully")

    def stop(self):
        """Stop the checkpoint manager"""
        if not self.running:
            return
        
        self.logger.info("Stopping checkpoint manager...")
        self.running = False
        
        if self.checkpoint_thread:
            self.checkpoint_thread.join(timeout=5)
        
        self.logger.info("Checkpoint manager stopped")

    def register_process(self, pid: int) -> bool:
        """Register a process for monitoring and checkpointing"""
        try:
            proc = psutil.Process(pid)
            
            process_info = {
                "name": proc.name(),
                "cmdline": " ".join(proc.cmdline()),
                "create_time": proc.create_time(),
                "working_dir": proc.cwd(),
                "registered_time": time.time(),
                "checkpoint_count": 0
            }
            
            self.active_processes[pid] = process_info
            self.checkpoints[pid] = []
            
            self.logger.info(f"Registered process {pid} ({proc.name()}) for checkpointing")
            return True
            
        except psutil.NoSuchProcess:
            self.logger.error(f"Process {pid} not found")
            return False
        except psutil.AccessDenied:
            self.logger.error(f"Access denied for process {pid}")
            return False
        except Exception as e:
            self.logger.error(f"Error registering process {pid}: {e}")
            return False

    def unregister_process(self, pid: int):
        """Unregister a process from monitoring"""
        if pid in self.active_processes:
            del self.active_processes[pid]
            self.logger.info(f"Unregistered process {pid}")

    def create_checkpoint(self, pid: int, checkpoint_id: Optional[str] = None) -> Optional[CheckpointInfo]:
        """Create a checkpoint for a specific process"""
        if pid not in self.active_processes:
            self.logger.error(f"Process {pid} not registered")
            return None
        
        if checkpoint_id is None:
            checkpoint_id = f"checkpoint_{int(time.time())}"
        
        # Create checkpoint directory
        checkpoint_dir = self.base_checkpoint_dir / str(pid) / checkpoint_id
        checkpoint_dir.mkdir(parents=True, exist_ok=True)
        
        self.logger.info(f"Creating checkpoint for PID {pid} at {checkpoint_dir}")
        
        try:
            # Check if process exists
            proc = psutil.Process(pid)
            
            if self.system_config["demo_mode"]:
                # Simulate checkpoint creation in demo mode
                checkpoint_info = self._simulate_checkpoint(pid, checkpoint_id, checkpoint_dir, proc)
            else:
                # Real CRIU checkpoint
                checkpoint_info = self._create_real_checkpoint(pid, checkpoint_id, checkpoint_dir, proc)
            
            if checkpoint_info and checkpoint_info.status == "created":
                # Add to checkpoint list
                if pid not in self.checkpoints:
                    self.checkpoints[pid] = []
                self.checkpoints[pid].append(checkpoint_info)
                
                # Maintain max checkpoints per PID
                max_checkpoints = self.config["max_checkpoints_per_pid"]
                if len(self.checkpoints[pid]) > max_checkpoints:
                    old_checkpoint = self.checkpoints[pid].pop(0)
                    self._cleanup_checkpoint(old_checkpoint)
                
                # Update process info
                self.active_processes[pid]["checkpoint_count"] += 1
                
                self.logger.info(f"Checkpoint created successfully for PID {pid}")
                return checkpoint_info
            else:
                self.logger.error(f"Failed to create checkpoint for PID {pid}")
                return None
                
        except psutil.NoSuchProcess:
            self.logger.error(f"Process {pid} no longer exists")
            return None
        except Exception as e:
            self.logger.error(f"Error creating checkpoint for PID {pid}: {e}")
            return None

    def _simulate_checkpoint(self, pid: int, checkpoint_id: str, checkpoint_dir: Path, proc: psutil.Process) -> CheckpointInfo:
        """Simulate checkpoint creation for demo mode"""
        # Create fake checkpoint files
        (checkpoint_dir / "core.img").write_text("fake checkpoint data")
        (checkpoint_dir / "pstree.img").write_text("fake process tree")
        (checkpoint_dir / "stats-dump").write_text("fake stats")
        
        # Calculate fake size
        size_bytes = sum(f.stat().st_size for f in checkpoint_dir.glob("*"))
        
        checkpoint_info = CheckpointInfo(
            pid=pid,
            checkpoint_id=checkpoint_id,
            timestamp=time.time(),
            checkpoint_dir=checkpoint_dir,
            process_name=proc.name(),
            cmdline=" ".join(proc.cmdline()),
            working_dir=proc.cwd(),
            size_bytes=size_bytes,
            status="created",
            metadata={"demo_mode": True, "simulated": True}
        )
        
        # Save checkpoint metadata
        self._save_checkpoint_metadata(checkpoint_info)
        
        return checkpoint_info

    def _create_real_checkpoint(self, pid: int, checkpoint_id: str, checkpoint_dir: Path, proc: psutil.Process) -> CheckpointInfo:
        """Create real CRIU checkpoint"""
        criu_cmd = [
            self.config["criu_binary"],
            "dump",
            "--tree", str(pid),
            "--images-dir", str(checkpoint_dir),
            "--log-file", str(checkpoint_dir / "dump.log"),
            "--log-level", "2"
        ]
        
        # Add configured options
        for option in self.config["dump_options"]:
            criu_cmd.append(option)
        
        try:
            # Run CRIU dump
            result = subprocess.run(criu_cmd, capture_output=True, text=True, timeout=30)
            
            if result.returncode == 0:
                # Calculate checkpoint size
                size_bytes = sum(f.stat().st_size for f in checkpoint_dir.glob("*"))
                
                checkpoint_info = CheckpointInfo(
                    pid=pid,
                    checkpoint_id=checkpoint_id,
                    timestamp=time.time(),
                    checkpoint_dir=checkpoint_dir,
                    process_name=proc.name(),
                    cmdline=" ".join(proc.cmdline()),
                    working_dir=proc.cwd(),
                    size_bytes=size_bytes,
                    status="created",
                    metadata={"criu_cmd": " ".join(criu_cmd), "demo_mode": False}
                )
                
                # Save checkpoint metadata
                self._save_checkpoint_metadata(checkpoint_info)
                
                return checkpoint_info
            else:
                self.logger.error(f"CRIU dump failed: {result.stderr}")
                checkpoint_info = CheckpointInfo(
                    pid=pid,
                    checkpoint_id=checkpoint_id,
                    timestamp=time.time(),
                    checkpoint_dir=checkpoint_dir,
                    process_name=proc.name(),
                    cmdline=" ".join(proc.cmdline()),
                    working_dir=proc.cwd(),
                    size_bytes=0,
                    status="failed",
                    metadata={"error": result.stderr, "demo_mode": False}
                )
                return checkpoint_info
                
        except subprocess.TimeoutExpired:
            self.logger.error(f"CRIU dump timeout for PID {pid}")
            return None
        except Exception as e:
            self.logger.error(f"Error running CRIU dump: {e}")
            return None

    def restore_process(self, pid: int, checkpoint_id: Optional[str] = None) -> bool:
        """Restore a process from checkpoint"""
        if pid not in self.checkpoints or not self.checkpoints[pid]:
            self.logger.error(f"No checkpoints found for PID {pid}")
            return False
        
        # Select checkpoint
        if checkpoint_id:
            checkpoint_info = None
            for cp in self.checkpoints[pid]:
                if cp.checkpoint_id == checkpoint_id:
                    checkpoint_info = cp
                    break
            if not checkpoint_info:
                self.logger.error(f"Checkpoint {checkpoint_id} not found for PID {pid}")
                return False
        else:
            # Use latest checkpoint
            checkpoint_info = self.checkpoints[pid][-1]
        
        self.logger.info(f"Restoring process {pid} from checkpoint {checkpoint_info.checkpoint_id}")
        
        try:
            if self.system_config["demo_mode"]:
                # Simulate restore in demo mode
                success = self._simulate_restore(checkpoint_info)
            else:
                # Real CRIU restore
                success = self._restore_real_checkpoint(checkpoint_info)
            
            # Record restore attempt
            restore_record = {
                "pid": pid,
                "checkpoint_id": checkpoint_info.checkpoint_id,
                "timestamp": time.time(),
                "success": success,
                "method": "simulated" if self.system_config["demo_mode"] else "criu"
            }
            self.restore_history.append(restore_record)
            
            if success:
                checkpoint_info.status = "restored"
                self.logger.info(f"Process {pid} restored successfully")
            else:
                self.logger.error(f"Failed to restore process {pid}")
            
            return success
            
        except Exception as e:
            self.logger.error(f"Error restoring process {pid}: {e}")
            return False

    def _simulate_restore(self, checkpoint_info: CheckpointInfo) -> bool:
        """Simulate process restore for demo mode"""
        self.logger.info(f"Simulating restore of PID {checkpoint_info.pid}")
        time.sleep(1)  # Simulate restore time
        return True

    def _restore_real_checkpoint(self, checkpoint_info: CheckpointInfo) -> bool:
        """Restore process using real CRIU"""
        criu_cmd = [
            self.config["criu_binary"],
            "restore",
            "--images-dir", str(checkpoint_info.checkpoint_dir),
            "--log-file", str(checkpoint_info.checkpoint_dir / "restore.log"),
            "--log-level", "2"
        ]
        
        try:
            # Kill existing process if it's still running
            try:
                proc = psutil.Process(checkpoint_info.pid)
                proc.terminate()
                proc.wait(timeout=5)
            except psutil.NoSuchProcess:
                pass  # Process already dead
            except psutil.TimeoutExpired:
                proc.kill()
            
            # Run CRIU restore
            result = subprocess.run(criu_cmd, capture_output=True, text=True, timeout=30)
            
            if result.returncode == 0:
                self.logger.info(f"CRIU restore successful for PID {checkpoint_info.pid}")
                return True
            else:
                self.logger.error(f"CRIU restore failed: {result.stderr}")
                return False
                
        except subprocess.TimeoutExpired:
            self.logger.error(f"CRIU restore timeout for PID {checkpoint_info.pid}")
            return False
        except Exception as e:
            self.logger.error(f"Error running CRIU restore: {e}")
            return False

    def _checkpoint_loop(self):
        """Periodic checkpoint creation loop"""
        self.logger.info("Starting periodic checkpoint loop")
        
        while self.running:
            try:
                current_time = time.time()
                
                # Check each registered process
                for pid in list(self.active_processes.keys()):
                    try:
                        # Check if process still exists
                        proc = psutil.Process(pid)
                        
                        # Get last checkpoint time
                        last_checkpoint_time = 0
                        if pid in self.checkpoints and self.checkpoints[pid]:
                            last_checkpoint_time = self.checkpoints[pid][-1].timestamp
                        
                        # Create checkpoint if interval passed
                        if current_time - last_checkpoint_time >= self.config["checkpoint_interval"]:
                            self.create_checkpoint(pid)
                            
                    except psutil.NoSuchProcess:
                        # Process no longer exists, unregister it
                        self.unregister_process(pid)
                        self.logger.info(f"Unregistered dead process {pid}")
                    except Exception as e:
                        self.logger.error(f"Error in checkpoint loop for PID {pid}: {e}")
                
                # Sleep until next check
                time.sleep(min(self.config["checkpoint_interval"], 30))
                
            except Exception as e:
                self.logger.error(f"Error in checkpoint loop: {e}")
                time.sleep(5)

    def _save_checkpoint_metadata(self, checkpoint_info: CheckpointInfo):
        """Save checkpoint metadata to JSON file"""
        metadata_file = checkpoint_info.checkpoint_dir / "shosk_metadata.json"
        try:
            with open(metadata_file, 'w') as f:
                json.dump(asdict(checkpoint_info), f, indent=2, default=str)
        except Exception as e:
            self.logger.error(f"Error saving checkpoint metadata: {e}")

    def _cleanup_checkpoint(self, checkpoint_info: CheckpointInfo):
        """Clean up old checkpoint"""
        try:
            if checkpoint_info.checkpoint_dir.exists():
                shutil.rmtree(checkpoint_info.checkpoint_dir)
            checkpoint_info.status = "deleted"
            self.logger.info(f"Cleaned up checkpoint {checkpoint_info.checkpoint_id}")
        except Exception as e:
            self.logger.error(f"Error cleaning up checkpoint: {e}")

    def get_process_checkpoints(self, pid: int) -> List[CheckpointInfo]:
        """Get all checkpoints for a process"""
        return self.checkpoints.get(pid, [])

    def get_all_checkpoints(self) -> Dict[int, List[CheckpointInfo]]:
        """Get all checkpoints"""
        return self.checkpoints.copy()

    def get_registered_processes(self) -> Dict[int, Dict]:
        """Get all registered processes"""
        return self.active_processes.copy()

    def get_restore_history(self) -> List[Dict]:
        """Get restore history"""
        return self.restore_history.copy()

    def get_checkpoint_stats(self) -> Dict:
        """Get checkpoint statistics"""
        total_checkpoints = sum(len(cps) for cps in self.checkpoints.values())
        total_size = sum(cp.size_bytes for cps in self.checkpoints.values() for cp in cps)
        
        return {
            "registered_processes": len(self.active_processes),
            "total_checkpoints": total_checkpoints,
            "total_size_bytes": total_size,
            "total_size_mb": total_size / 1024 / 1024,
            "restore_attempts": len(self.restore_history),
            "successful_restores": sum(1 for r in self.restore_history if r["success"])
        }

def main():
    """Main entry point for standalone execution"""
    if os.geteuid() != 0:
        print("Warning: CRIU typically requires root privileges")
    
    manager = CRIUCheckpointManager()
    
    try:
        manager.start()
        print("SHOSK Checkpoint Manager started. Press Ctrl+C to stop.")
        
        # Demo: Register current process
        current_pid = os.getpid()
        manager.register_process(current_pid)
        
        # Keep main thread alive
        while manager.running:
            time.sleep(1)
            
    except KeyboardInterrupt:
        print("\nShutdown requested...")
    finally:
        manager.stop()

if __name__ == "__main__":
    main()