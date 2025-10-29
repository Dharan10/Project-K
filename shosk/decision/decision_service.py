#!/usr/bin/env python3
"""
SHOSK Decision Service
AI-based decision making for process rollback and threat response

Developer: Dharan & Project K Team
A product of Project K - github.com/dharan10
"""

import os
import sys
import json
import time
import socket
import threading
from typing import Dict, List, Optional, Tuple
from datetime import datetime, timedelta
from collections import defaultdict, deque
import signal

# Add parent directory to path for imports
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from config import DECISION_CONFIG, PREDICTOR_CONFIG, CHECKPOINT_CONFIG, SYSTEM_CONFIG
from logger import setup_logger

# Import other SHOSK components
try:
    from checkpoint.checkpoint_mgr import CRIUCheckpointManager
    from predictor.infer import SyscallInferenceEngine
except ImportError as e:
    print(f"Warning: Could not import SHOSK components: {e}")

class ThreatResponse:
    """Threat response actions and metadata"""
    
    def __init__(self, pid: int, threat_level: float, action: str, 
                 prediction_data: Dict, timestamp: float = None):
        self.pid = pid
        self.threat_level = threat_level
        self.action = action
        self.prediction_data = prediction_data
        self.timestamp = timestamp or time.time()
        self.executed = False
        self.success = None
        self.execution_time = None
        self.error_message = None

class DecisionService:
    """AI-powered decision service for threat response"""
    
    def __init__(self):
        self.logger = setup_logger(__name__, "decision")
        self.config = DECISION_CONFIG
        self.predictor_config = PREDICTOR_CONFIG
        self.checkpoint_config = CHECKPOINT_CONFIG
        self.system_config = SYSTEM_CONFIG
        
        # Component managers
        self.checkpoint_manager = None
        self.inference_engine = None
        
        # Decision tracking
        self.threat_responses: List[ThreatResponse] = []
        self.pid_threat_history: Dict[int, deque] = defaultdict(lambda: deque(maxlen=10))
        self.rollback_cooldowns: Dict[int, float] = {}  # PID -> last rollback time
        self.false_positive_tracker: Dict[int, int] = defaultdict(int)
        
        # Communication
        self.alert_socket_path = self.config["alert_socket"]
        self.alert_server = None
        self.clients = []
        
        # Control
        self.running = False
        self.alert_thread = None
        self.decision_thread = None
        
        # Statistics
        self.stats = {
            "total_alerts": 0,
            "rollbacks_executed": 0,
            "rollbacks_successful": 0,
            "false_positives": 0,
            "true_positives": 0,
            "processes_monitored": 0
        }
        
        # Setup signal handlers
        signal.signal(signal.SIGINT, self._signal_handler)
        signal.signal(signal.SIGTERM, self._signal_handler)
        
        self.logger.info("DecisionService initialized")

    def _signal_handler(self, signum, frame):
        """Handle shutdown signals"""
        self.logger.info(f"Received signal {signum}, shutting down...")
        self.stop()

    def start(self):
        """Start the decision service"""
        if self.running:
            self.logger.warning("Decision service already running")
            return
        
        self.logger.info("Starting SHOSK decision service...")
        self.running = True
        
        # Initialize component managers
        self._initialize_components()
        
        # Start alert listener
        self.alert_thread = threading.Thread(target=self._alert_listener)
        self.alert_thread.daemon = True
        self.alert_thread.start()
        
        # Start decision processing thread
        self.decision_thread = threading.Thread(target=self._decision_loop)
        self.decision_thread.daemon = True
        self.decision_thread.start()
        
        self.logger.info("Decision service started successfully")

    def stop(self):
        """Stop the decision service"""
        if not self.running:
            return
        
        self.logger.info("Stopping decision service...")
        self.running = False
        
        # Stop component managers
        if self.checkpoint_manager:
            self.checkpoint_manager.stop()
        if self.inference_engine:
            self.inference_engine.stop()
        
        # Cleanup socket
        if self.alert_server:
            try:
                self.alert_server.close()
                if os.path.exists(self.alert_socket_path):
                    os.unlink(self.alert_socket_path)
            except Exception as e:
                self.logger.error(f"Error cleaning up alert socket: {e}")
        
        # Wait for threads
        if self.alert_thread:
            self.alert_thread.join(timeout=2)
        if self.decision_thread:
            self.decision_thread.join(timeout=2)
        
        self.logger.info("Decision service stopped")

    def _initialize_components(self):
        """Initialize checkpoint manager and inference engine"""
        try:
            # Initialize checkpoint manager
            self.checkpoint_manager = CRIUCheckpointManager()
            self.checkpoint_manager.start()
            self.logger.info("Checkpoint manager initialized")
            
            # Initialize inference engine if not in demo mode
            if not self.system_config.get("demo_mode", False):
                self.inference_engine = SyscallInferenceEngine()
                # Don't start inference engine here - it should be started separately
                self.logger.info("Inference engine reference initialized")
            
        except Exception as e:
            self.logger.error(f"Error initializing components: {e}")
            if not self.system_config.get("demo_mode", False):
                raise

    def _alert_listener(self):
        """Listen for alerts from the predictor"""
        self.logger.info("Starting alert listener...")
        
        try:
            # Remove existing socket
            if os.path.exists(self.alert_socket_path):
                os.unlink(self.alert_socket_path)
            
            self.alert_server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            self.alert_server.bind(self.alert_socket_path)
            self.alert_server.listen(5)
            
            self.logger.info(f"Alert server listening on {self.alert_socket_path}")
            
            while self.running:
                try:
                    self.alert_server.settimeout(1.0)
                    client, addr = self.alert_server.accept()
                    
                    # Handle client in separate thread
                    client_thread = threading.Thread(
                        target=self._handle_alert_client, 
                        args=(client,)
                    )
                    client_thread.daemon = True
                    client_thread.start()
                    
                except socket.timeout:
                    continue
                except Exception as e:
                    if self.running:
                        self.logger.error(f"Alert server error: {e}")
                    break
                    
        except Exception as e:
            self.logger.error(f"Failed to start alert server: {e}")

    def _handle_alert_client(self, client: socket.socket):
        """Handle individual alert client connection"""
        try:
            buffer = ""
            while self.running:
                data = client.recv(4096).decode('utf-8')
                if not data:
                    break
                
                buffer += data
                lines = buffer.split('\n')
                buffer = lines[-1]  # Keep incomplete line
                
                for line in lines[:-1]:
                    if line.strip():
                        try:
                            alert_data = json.loads(line)
                            self._process_alert(alert_data)
                        except json.JSONDecodeError as e:
                            self.logger.warning(f"Invalid alert JSON: {e}")
                            
        except Exception as e:
            self.logger.error(f"Error handling alert client: {e}")
        finally:
            client.close()

    def _process_alert(self, alert_data: Dict):
        """Process incoming threat alert"""
        try:
            pid = alert_data["pid"]
            prediction = alert_data["prediction"]
            timestamp = alert_data.get("timestamp", time.time())
            
            self.stats["total_alerts"] += 1
            
            self.logger.warning(
                f"Threat alert received for PID {pid}: "
                f"Score={prediction['score']:.3f}, "
                f"Confidence={prediction['confidence']:.3f}"
            )
            
            # Create threat response
            threat_response = ThreatResponse(
                pid=pid,
                threat_level=prediction["confidence"],
                action="evaluate",
                prediction_data=prediction,
                timestamp=timestamp
            )
            
            # Add to processing queue
            self.threat_responses.append(threat_response)
            
            # Update threat history
            self.pid_threat_history[pid].append({
                "timestamp": timestamp,
                "score": prediction["score"],
                "confidence": prediction["confidence"],
                "sequence": prediction.get("sequence", [])
            })
            
        except Exception as e:
            self.logger.error(f"Error processing alert: {e}")

    def _decision_loop(self):
        """Main decision processing loop"""
        self.logger.info("Starting decision processing loop")
        
        while self.running:
            try:
                # Process pending threat responses
                for response in list(self.threat_responses):
                    if not response.executed:
                        self._evaluate_threat_response(response)
                
                # Clean up old responses
                cutoff_time = time.time() - 3600  # Keep 1 hour of history
                self.threat_responses = [
                    r for r in self.threat_responses 
                    if r.timestamp > cutoff_time
                ]
                
                time.sleep(1)  # Process decisions every second
                
            except Exception as e:
                self.logger.error(f"Error in decision loop: {e}")
                time.sleep(5)

    def _evaluate_threat_response(self, response: ThreatResponse):
        """Evaluate and execute threat response"""
        pid = response.pid
        
        try:
            # Check if PID is in cooldown
            if self._is_in_cooldown(pid):
                self.logger.info(f"PID {pid} in rollback cooldown, skipping")
                response.executed = True
                response.success = False
                response.error_message = "In cooldown period"
                return
            
            # Analyze threat pattern
            decision = self._analyze_threat_pattern(response)
            
            if decision["action"] == "rollback":
                self.logger.warning(f"Executing rollback for PID {pid}")
                success = self._execute_rollback(pid, response)
                
                if success:
                    self.stats["rollbacks_successful"] += 1
                    self.stats["true_positives"] += 1
                    self.rollback_cooldowns[pid] = time.time()
                else:
                    self.stats["false_positives"] += 1
                
                self.stats["rollbacks_executed"] += 1
                
            elif decision["action"] == "monitor":
                self.logger.info(f"Enhanced monitoring for PID {pid}")
                self._enhance_monitoring(pid)
                response.executed = True
                response.success = True
                
            elif decision["action"] == "ignore":
                self.logger.debug(f"Ignoring threat for PID {pid}: {decision['reason']}")
                response.executed = True
                response.success = True
                
            response.action = decision["action"]
            
        except Exception as e:
            self.logger.error(f"Error evaluating threat response for PID {pid}: {e}")
            response.executed = True
            response.success = False
            response.error_message = str(e)

    def _analyze_threat_pattern(self, response: ThreatResponse) -> Dict:
        """Analyze threat pattern and decide on action"""
        pid = response.pid
        threat_level = response.threat_level
        prediction = response.prediction_data
        
        # Get threat history for this PID
        history = list(self.pid_threat_history[pid])
        
        # Decision factors
        factors = {
            "confidence": prediction.get("confidence", 0),
            "score": prediction.get("score", 0),
            "history_count": len(history),
            "recent_threats": sum(1 for h in history if time.time() - h["timestamp"] < 300),  # Last 5 minutes
            "sequence_risk": self._assess_sequence_risk(prediction.get("sequence", [])),
            "process_importance": self._assess_process_importance(pid)
        }
        
        # Decision logic
        if factors["confidence"] >= 0.9 and factors["score"] >= 0.8:
            if factors["recent_threats"] >= 3 or factors["sequence_risk"] >= 0.8:
                return {"action": "rollback", "reason": "High confidence multiple threats", "factors": factors}
        
        if factors["confidence"] >= 0.8 and factors["sequence_risk"] >= 0.7:
            return {"action": "rollback", "reason": "High risk sequence detected", "factors": factors}
        
        if factors["confidence"] >= 0.6 and factors["recent_threats"] >= 2:
            return {"action": "monitor", "reason": "Moderate confidence recurring threats", "factors": factors}
        
        if factors["process_importance"] >= 0.8:
            return {"action": "monitor", "reason": "Important process protection", "factors": factors}
        
        return {"action": "ignore", "reason": "Low threat assessment", "factors": factors}

    def _assess_sequence_risk(self, sequence: List[str]) -> float:
        """Assess risk level of syscall sequence"""
        if not sequence:
            return 0.0
        
        # High-risk patterns
        high_risk_patterns = [
            ["chmod", "execve"],
            ["ptrace", "write"],
            ["socket", "connect", "sendto"],
            ["unlink", "rmdir"]
        ]
        
        # Medium-risk syscalls
        medium_risk_syscalls = {"execve", "ptrace", "chmod", "chown", "socket", "connect"}
        
        risk_score = 0.0
        
        # Check for high-risk patterns
        for pattern in high_risk_patterns:
            if self._sequence_contains_pattern(sequence, pattern):
                risk_score += 0.3
        
        # Check for medium-risk syscalls
        medium_risk_count = sum(1 for syscall in sequence if syscall in medium_risk_syscalls)
        risk_score += min(medium_risk_count * 0.1, 0.5)
        
        return min(risk_score, 1.0)

    def _sequence_contains_pattern(self, sequence: List[str], pattern: List[str]) -> bool:
        """Check if sequence contains a specific pattern"""
        if len(pattern) > len(sequence):
            return False
        
        for i in range(len(sequence) - len(pattern) + 1):
            if sequence[i:i+len(pattern)] == pattern:
                return True
        return False

    def _assess_process_importance(self, pid: int) -> float:
        """Assess importance of process (0.0 = low, 1.0 = critical)"""
        try:
            import psutil
            proc = psutil.Process(pid)
            
            # System processes are more important
            if proc.ppid() == 1:  # Init child
                return 0.7
            
            # Check for important process names
            important_names = {"sshd", "systemd", "kernel", "init", "dbus"}
            if proc.name().lower() in important_names:
                return 0.9
            
            # User processes are less critical
            return 0.3
            
        except:
            return 0.5  # Default importance

    def _is_in_cooldown(self, pid: int) -> bool:
        """Check if PID is in rollback cooldown period"""
        if pid not in self.rollback_cooldowns:
            return False
        
        cooldown_time = self.config["rollback_cooldown"]
        return time.time() - self.rollback_cooldowns[pid] < cooldown_time

    def _execute_rollback(self, pid: int, response: ThreatResponse) -> bool:
        """Execute process rollback"""
        start_time = time.time()
        
        try:
            # Ensure process is registered for checkpointing
            if not self.checkpoint_manager.register_process(pid):
                self.logger.error(f"Failed to register PID {pid} for checkpointing")
                return False
            
            # Wait a moment for checkpoint to be created if needed
            time.sleep(1)
            
            # Attempt rollback
            success = self.checkpoint_manager.restore_process(pid)
            
            response.executed = True
            response.success = success
            response.execution_time = time.time() - start_time
            
            if success:
                self.logger.info(f"Successfully rolled back PID {pid}")
            else:
                self.logger.error(f"Failed to rollback PID {pid}")
                response.error_message = "Rollback operation failed"
            
            return success
            
        except Exception as e:
            self.logger.error(f"Error executing rollback for PID {pid}: {e}")
            response.executed = True
            response.success = False
            response.execution_time = time.time() - start_time
            response.error_message = str(e)
            return False

    def _enhance_monitoring(self, pid: int):
        """Enhance monitoring for a specific PID"""
        # In a real implementation, this would:
        # 1. Increase syscall collection frequency
        # 2. Add additional monitoring points
        # 3. Create more frequent checkpoints
        
        self.logger.info(f"Enhanced monitoring activated for PID {pid}")
        
        # Register for checkpointing if not already
        if self.checkpoint_manager:
            self.checkpoint_manager.register_process(pid)

    def get_threat_responses(self, limit: int = 100) -> List[Dict]:
        """Get recent threat responses"""
        recent_responses = sorted(
            self.threat_responses[-limit:], 
            key=lambda x: x.timestamp, 
            reverse=True
        )
        
        return [{
            "pid": r.pid,
            "threat_level": r.threat_level,
            "action": r.action,
            "timestamp": r.timestamp,
            "executed": r.executed,
            "success": r.success,
            "execution_time": r.execution_time,
            "error_message": r.error_message,
            "prediction_score": r.prediction_data.get("score", 0),
            "prediction_confidence": r.prediction_data.get("confidence", 0)
        } for r in recent_responses]

    def get_pid_threat_history(self, pid: int) -> List[Dict]:
        """Get threat history for specific PID"""
        return list(self.pid_threat_history.get(pid, []))

    def get_statistics(self) -> Dict:
        """Get decision service statistics"""
        return {
            **self.stats,
            "active_cooldowns": len([
                pid for pid, time_val in self.rollback_cooldowns.items()
                if time.time() - time_val < self.config["rollback_cooldown"]
            ]),
            "threat_responses_pending": len([
                r for r in self.threat_responses if not r.executed
            ]),
            "uptime_seconds": time.time() - (getattr(self, 'start_time', time.time()))
        }

    def force_rollback(self, pid: int) -> bool:
        """Force rollback of a specific PID (for CLI/manual intervention)"""
        self.logger.info(f"Manual rollback requested for PID {pid}")
        
        # Create fake threat response for manual rollback
        response = ThreatResponse(
            pid=pid,
            threat_level=1.0,
            action="rollback",
            prediction_data={"score": 1.0, "confidence": 1.0, "manual": True}
        )
        
        return self._execute_rollback(pid, response)

def main():
    """Main entry point for standalone execution"""
    if os.geteuid() != 0:
        print("Warning: Decision service may require root privileges for CRIU operations")
    
    decision_service = DecisionService()
    
    try:
        decision_service.start()
        print("SHOSK Decision Service started. Press Ctrl+C to stop.")
        
        # Keep main thread alive
        while decision_service.running:
            time.sleep(1)
            
    except KeyboardInterrupt:
        print("\nShutdown requested...")
    finally:
        decision_service.stop()

if __name__ == "__main__":
    main()