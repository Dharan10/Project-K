#!/usr/bin/env python3
"""
SHOSK eBPF Syscall Collector
Real-time system call monitoring using BCC (Berkeley Packet Filter Compiler)

Developer: Dharan & Project K Team
A product of Project K - github.com/dharan10
"""

import os
import sys
import json
import time
import socket
import threading
from collections import defaultdict, deque
from typing import Dict, List, Optional
import signal

# Add parent directory to path for imports
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from config import COLLECTOR_CONFIG, SYSTEM_CONFIG
from logger import setup_logger

try:
    import psutil
except ImportError as e:
    print(f"Error: Required dependency not installed: {e}")
    print("Please install: pip install psutil")
    sys.exit(1)

# Optional BCC import for eBPF functionality
try:
    from bcc import BPF
    BCC_AVAILABLE = True
except ImportError:
    BCC_AVAILABLE = False
    BPF = None

class SyscallCollector:
    """
    eBPF-based system call collector for real-time monitoring
    """
    
    def __init__(self):
        self.logger = setup_logger(__name__, "collector")
        self.config = COLLECTOR_CONFIG
        self.system_config = SYSTEM_CONFIG
        
        # Process monitoring data structures
        self.pid_syscalls: Dict[int, deque] = defaultdict(lambda: deque(maxlen=self.config["max_history_per_pid"]))
        self.monitored_pids: set = set()
        self.process_info: Dict[int, dict] = {}
        
        # Communication
        self.socket_path = self.config["socket_path"]
        self.socket_server = None
        self.clients = []
        
        # Control flags
        self.running = False
        self.collection_thread = None
        self.server_thread = None
        
        # BPF program
        self.bpf = None
        self.setup_bpf_program()
        
        # Setup signal handlers
        signal.signal(signal.SIGINT, self._signal_handler)
        signal.signal(signal.SIGTERM, self._signal_handler)
        
        self.logger.info("SyscallCollector initialized")

    def setup_bpf_program(self):
        """Setup eBPF program for syscall tracing"""
        if not BCC_AVAILABLE:
            self.logger.warning("BCC not available - eBPF functionality disabled")
            return
            
        bpf_text = '''
        #include <uapi/linux/ptrace.h>
        #include <linux/sched.h>
        #include <linux/fs.h>

        struct syscall_data {
            u32 pid;
            u32 tid;
            u32 uid;
            u64 ts;
            u64 syscall_id;
            char comm[TASK_COMM_LEN];
            char filename[256];
        };

        BPF_PERF_OUTPUT(syscall_events);
        BPF_HASH(start_times, u32);

        // Syscall enter tracepoint
        TRACEPOINT_PROBE(raw_syscalls, sys_enter) {
            u64 pid_tgid = bpf_get_current_pid_tgid();
            u32 pid = pid_tgid >> 32;
            u32 tid = pid_tgid;
            
            // Filter out kernel threads
            if (pid == 0) return 0;
            
            struct syscall_data data = {};
            data.pid = pid;
            data.tid = tid;
            data.uid = bpf_get_current_uid_gid();
            data.ts = bpf_ktime_get_ns();
            data.syscall_id = args->id;
            
            bpf_get_current_comm(&data.comm, sizeof(data.comm));
            
            // Try to get filename for file operations
            if (args->args[0]) {
                bpf_probe_read_user_str(&data.filename, sizeof(data.filename), (void*)args->args[0]);
            }
            
            syscall_events.perf_submit(args, &data, sizeof(data));
            return 0;
        }
        '''
        
        try:
            if BCC_AVAILABLE:
                self.bpf = BPF(text=bpf_text)
                self.logger.info("eBPF program loaded successfully")
            else:
                self.bpf = None
                self.logger.info("eBPF program skipped (BCC not available)")
        except Exception as e:
            self.logger.error(f"Failed to load eBPF program: {e}")
            if not self.system_config.get("demo_mode", False):
                raise

    def _signal_handler(self, signum, frame):
        """Handle shutdown signals"""
        self.logger.info(f"Received signal {signum}, shutting down...")
        self.stop()

    def start(self):
        """Start the syscall collector"""
        if self.running:
            self.logger.warning("Collector already running")
            return
            
        self.logger.info("Starting SHOSK syscall collector...")
        self.running = True
        
        # Start socket server
        self.server_thread = threading.Thread(target=self._start_socket_server)
        self.server_thread.daemon = True
        self.server_thread.start()
        
        # Start collection thread
        self.collection_thread = threading.Thread(target=self._collect_syscalls)
        self.collection_thread.daemon = True
        self.collection_thread.start()
        
        self.logger.info("Syscall collector started successfully")

    def stop(self):
        """Stop the syscall collector"""
        if not self.running:
            return
            
        self.logger.info("Stopping syscall collector...")
        self.running = False
        
        # Cleanup socket
        if self.socket_server:
            try:
                self.socket_server.close()
                if os.path.exists(self.socket_path):
                    os.unlink(self.socket_path)
            except Exception as e:
                self.logger.error(f"Error cleaning up socket: {e}")
        
        # Wait for threads
        if self.collection_thread:
            self.collection_thread.join(timeout=2)
        if self.server_thread:
            self.server_thread.join(timeout=2)
            
        self.logger.info("Syscall collector stopped")

    def _start_socket_server(self):
        """Start Unix domain socket server for real-time streaming"""
        try:
            # Remove existing socket
            if os.path.exists(self.socket_path):
                os.unlink(self.socket_path)
                
            self.socket_server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            self.socket_server.bind(self.socket_path)
            self.socket_server.listen(5)
            
            self.logger.info(f"Socket server listening on {self.socket_path}")
            
            while self.running:
                try:
                    self.socket_server.settimeout(1.0)
                    client, addr = self.socket_server.accept()
                    self.clients.append(client)
                    self.logger.info("New client connected to syscall stream")
                except socket.timeout:
                    continue
                except Exception as e:
                    if self.running:
                        self.logger.error(f"Socket server error: {e}")
                    break
                    
        except Exception as e:
            self.logger.error(f"Failed to start socket server: {e}")

    def _collect_syscalls(self):
        """Main syscall collection loop"""
        self.logger.info("Starting syscall collection loop")
        
        if not BCC_AVAILABLE or self.bpf is None:
            self.logger.warning("eBPF not available - running in simulation mode")
            self._simulate_syscall_collection()
            return
        
        def print_event(cpu, data, size):
            """Process eBPF events"""
            try:
                event = self.bpf["syscall_events"].event(data)
                self._process_syscall_event(event)
            except Exception as e:
                self.logger.error(f"Error processing syscall event: {e}")
        
        # Setup perf buffer
        self.bpf["syscall_events"].open_perf_buffer(print_event)
        
        while self.running:
            try:
                self.bpf.perf_buffer_poll(timeout=100)
            except KeyboardInterrupt:
                break
            except Exception as e:
                self.logger.error(f"Error in syscall collection: {e}")
                time.sleep(0.1)

    def _simulate_syscall_collection(self):
        """Simulate syscall collection for demo mode"""
        import random
        
        demo_syscalls = ["read", "write", "open", "close", "execve", "chmod", "socket"]
        demo_processes = [1234, 5678, 9999]
        
        while self.running:
            try:
                # Generate fake syscall events
                for _ in range(random.randint(1, 3)):
                    if not self.running:
                        break
                        
                    fake_event = type('Event', (), {
                        'pid': random.choice(demo_processes),
                        'tid': random.randint(1000, 9999),
                        'uid': 1000,
                        'ts': int(time.time() * 1000000000),
                        'syscall_id': random.randint(0, 300),
                        'comm': b'demo_process',
                        'filename': b'/tmp/demo_file'
                    })()
                    
                    self._process_syscall_event(fake_event)
                
                time.sleep(2)  # Slower simulation rate
                
            except KeyboardInterrupt:
                break
            except Exception as e:
                self.logger.error(f"Error in syscall simulation: {e}")
                time.sleep(1)

    def _process_syscall_event(self, event):
        """Process individual syscall events"""
        pid = event.pid
        syscall_id = event.syscall_id
        timestamp = event.ts
        comm = event.comm.decode('utf-8', 'replace')
        filename = event.filename.decode('utf-8', 'replace') if event.filename else ""
        
        # Get syscall name
        syscall_name = self._get_syscall_name(syscall_id)
        
        # Skip if not in monitored syscalls
        if syscall_name not in self.config["monitored_syscalls"]:
            return
        
        # Create syscall record
        syscall_record = {
            "pid": pid,
            "tid": event.tid,
            "uid": event.uid,
            "timestamp": timestamp,
            "syscall_id": syscall_id,
            "syscall_name": syscall_name,
            "comm": comm,
            "filename": filename
        }
        
        # Add to PID history
        self.pid_syscalls[pid].append(syscall_record)
        
        # Update process info
        if pid not in self.process_info:
            try:
                proc = psutil.Process(pid)
                self.process_info[pid] = {
                    "name": proc.name(),
                    "cmdline": " ".join(proc.cmdline()),
                    "create_time": proc.create_time(),
                    "first_seen": time.time()
                }
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                self.process_info[pid] = {
                    "name": comm,
                    "cmdline": comm,
                    "create_time": 0,
                    "first_seen": time.time()
                }
        
        # Stream to connected clients
        self._stream_to_clients(syscall_record)
        
        # Log suspicious patterns
        if self._is_suspicious_pattern(pid, syscall_record):
            self.logger.warning(f"Suspicious pattern detected for PID {pid}: {syscall_name}")

    def _get_syscall_name(self, syscall_id: int) -> str:
        """Convert syscall ID to name"""
        # This is a simplified mapping - in practice, you'd use the system's syscall table
        syscall_map = {
            0: "read", 1: "write", 2: "open", 3: "close", 4: "stat",
            5: "fstat", 6: "lstat", 7: "poll", 8: "lseek", 9: "mmap",
            10: "mprotect", 11: "munmap", 12: "brk", 13: "rt_sigaction",
            14: "rt_sigprocmask", 15: "rt_sigreturn", 16: "ioctl", 17: "pread64",
            18: "pwrite64", 19: "readv", 20: "writev", 21: "access",
            22: "pipe", 23: "select", 24: "sched_yield", 25: "mremap",
            59: "execve", 90: "chmod", 92: "chown", 87: "unlink",
            41: "socket", 42: "connect", 49: "bind", 50: "listen",
            43: "accept", 44: "sendto", 45: "recvfrom", 101: "ptrace",
            62: "kill", 257: "openat", 84: "rmdir"
        }
        return syscall_map.get(syscall_id, f"syscall_{syscall_id}")

    def _is_suspicious_pattern(self, pid: int, syscall_record: dict) -> bool:
        """Detect suspicious syscall patterns"""
        recent_syscalls = list(self.pid_syscalls[pid])[-5:]  # Last 5 syscalls
        syscall_names = [sc["syscall_name"] for sc in recent_syscalls]
        
        # Suspicious patterns
        suspicious_patterns = [
            ["chmod", "execve"],  # Permission change followed by execution
            ["socket", "connect", "sendto"],  # Network activity
            ["ptrace", "write"],  # Process injection
            ["unlink", "rmdir", "unlink"],  # File deletion spree
        ]
        
        for pattern in suspicious_patterns:
            if self._contains_pattern(syscall_names, pattern):
                return True
                
        return False

    def _contains_pattern(self, syscalls: List[str], pattern: List[str]) -> bool:
        """Check if syscall sequence contains a pattern"""
        if len(pattern) > len(syscalls):
            return False
            
        for i in range(len(syscalls) - len(pattern) + 1):
            if syscalls[i:i+len(pattern)] == pattern:
                return True
        return False

    def _stream_to_clients(self, syscall_record: dict):
        """Stream syscall data to connected clients"""
        if not self.clients:
            return
            
        message = json.dumps(syscall_record) + "\n"
        message_bytes = message.encode('utf-8')
        
        # Send to all connected clients
        disconnected_clients = []
        for client in self.clients:
            try:
                client.send(message_bytes)
            except (BrokenPipeError, ConnectionResetError):
                disconnected_clients.append(client)
            except Exception as e:
                self.logger.error(f"Error streaming to client: {e}")
                disconnected_clients.append(client)
        
        # Remove disconnected clients
        for client in disconnected_clients:
            self.clients.remove(client)
            try:
                client.close()
            except:
                pass

    def get_process_syscalls(self, pid: int) -> List[dict]:
        """Get syscall history for a specific PID"""
        return list(self.pid_syscalls.get(pid, []))

    def get_monitored_processes(self) -> Dict[int, dict]:
        """Get all monitored processes"""
        active_processes = {}
        for pid, info in self.process_info.items():
            if pid in self.pid_syscalls and len(self.pid_syscalls[pid]) > 0:
                active_processes[pid] = {
                    **info,
                    "syscall_count": len(self.pid_syscalls[pid]),
                    "last_activity": max(sc["timestamp"] for sc in self.pid_syscalls[pid])
                }
        return active_processes

    def add_monitored_pid(self, pid: int):
        """Add PID to monitoring list"""
        self.monitored_pids.add(pid)
        self.logger.info(f"Added PID {pid} to monitoring list")

    def remove_monitored_pid(self, pid: int):
        """Remove PID from monitoring list"""
        self.monitored_pids.discard(pid)
        if pid in self.pid_syscalls:
            del self.pid_syscalls[pid]
        if pid in self.process_info:
            del self.process_info[pid]
        self.logger.info(f"Removed PID {pid} from monitoring list")

def main():
    """Main entry point for standalone execution"""
    if os.geteuid() != 0:
        print("Error: This program requires root privileges to access eBPF")
        sys.exit(1)
    
    collector = SyscallCollector()
    
    try:
        collector.start()
        print("SHOSK Syscall Collector started. Press Ctrl+C to stop.")
        
        # Keep main thread alive
        while collector.running:
            time.sleep(1)
            
    except KeyboardInterrupt:
        print("\nShutdown requested...")
    finally:
        collector.stop()

if __name__ == "__main__":
    main()