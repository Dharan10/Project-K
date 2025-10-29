#!/usr/bin/env python3
"""
SHOSK AI Predictor - Inference Module
ONNX Runtime inference server for real-time syscall sequence analysis

Developer: Dharan & Project K Team
A product of Project K - github.com/dharan10
"""

import os
import sys
import json
import time
import socket
import threading
import pickle
from collections import deque
from typing import List, Dict, Optional, Tuple
import numpy as np

# Add parent directory to path for imports
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from config import PREDICTOR_CONFIG, COLLECTOR_CONFIG, DECISION_CONFIG
from logger import setup_logger

try:
    import onnxruntime as ort
    ONNX_AVAILABLE = True
except ImportError:
    ONNX_AVAILABLE = False
    ort = None

class SyscallInferenceEngine:
    """ONNX-based inference engine for syscall sequence analysis"""
    
    def __init__(self):
        self.logger = setup_logger(__name__, "predictor")
        self.config = PREDICTOR_CONFIG
        self.collector_config = COLLECTOR_CONFIG
        self.decision_config = DECISION_CONFIG
        
        # Model components
        self.session = None
        self.syscall_encoder = None
        self.sequence_length = self.config["sequence_length"]
        
        # Process tracking
        self.pid_sequences: Dict[int, deque] = {}
        self.predictions_cache: Dict[int, List[Dict]] = {}
        
        # Communication
        self.collector_socket = None
        self.decision_socket = None
        
        # Control
        self.running = False
        self.inference_thread = None
        self.collection_thread = None
        
        self.logger.info("SyscallInferenceEngine initialized")

    def load_model(self):
        """Load ONNX model and encoder"""
        if not ONNX_AVAILABLE:
            self.logger.warning("ONNX Runtime not available - using simulation mode")
            self._setup_simulation_mode()
            return
            
        model_path = self.config["model_path"]
        encoder_path = model_path.parent / "syscall_encoder.pkl"
        
        if not model_path.exists():
            self.logger.warning(f"Model file not found: {model_path} - using simulation mode")
            self._setup_simulation_mode()
            return
        
        if not encoder_path.exists():
            self.logger.warning(f"Encoder file not found: {encoder_path} - using simulation mode")
            self._setup_simulation_mode()
            return
        
        try:
            # Load ONNX model
            self.session = ort.InferenceSession(str(model_path))
            self.logger.info(f"ONNX model loaded from {model_path}")
            
            # Load encoder
            with open(encoder_path, 'rb') as f:
                self.syscall_encoder = pickle.load(f)
            self.logger.info(f"Syscall encoder loaded with {len(self.syscall_encoder.classes_)} classes")
            
        except Exception as e:
            self.logger.error(f"Failed to load model: {e}")
            self._setup_simulation_mode()

    def _setup_simulation_mode(self):
        """Setup simulation mode without real AI model"""
        self.session = None
        self.syscall_encoder = None
        self.logger.info("Running in AI simulation mode")

    def start(self):
        """Start the inference engine"""
        if self.running:
            self.logger.warning("Inference engine already running")
            return
        
        self.logger.info("Starting SHOSK inference engine...")
        self.running = True
        
        # Load model
        self.load_model()
        
        # Start collection thread
        self.collection_thread = threading.Thread(target=self._collect_syscalls)
        self.collection_thread.daemon = True
        self.collection_thread.start()
        
        # Start inference thread
        self.inference_thread = threading.Thread(target=self._inference_loop)
        self.inference_thread.daemon = True
        self.inference_thread.start()
        
        self.logger.info("Inference engine started successfully")

    def stop(self):
        """Stop the inference engine"""
        if not self.running:
            return
        
        self.logger.info("Stopping inference engine...")
        self.running = False
        
        # Close sockets
        if self.collector_socket:
            self.collector_socket.close()
        if self.decision_socket:
            self.decision_socket.close()
        
        # Wait for threads
        if self.collection_thread:
            self.collection_thread.join(timeout=2)
        if self.inference_thread:
            self.inference_thread.join(timeout=2)
        
        self.logger.info("Inference engine stopped")

    def _collect_syscalls(self):
        """Collect syscalls from the collector socket"""
        self.logger.info("Starting syscall collection from collector...")
        
        while self.running:
            try:
                # Connect to collector socket
                self.collector_socket = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                self.collector_socket.connect(self.collector_config["socket_path"])
                self.logger.info("Connected to syscall collector")
                
                # Receive syscall data
                buffer = ""
                while self.running:
                    try:
                        data = self.collector_socket.recv(4096).decode('utf-8')
                        if not data:
                            break
                        
                        buffer += data
                        lines = buffer.split('\n')
                        buffer = lines[-1]  # Keep incomplete line
                        
                        for line in lines[:-1]:
                            if line.strip():
                                try:
                                    syscall_data = json.loads(line)
                                    self._process_syscall(syscall_data)
                                except json.JSONDecodeError as e:
                                    self.logger.warning(f"Invalid JSON data: {e}")
                    
                    except socket.timeout:
                        continue
                    except Exception as e:
                        self.logger.error(f"Error receiving syscall data: {e}")
                        break
                
            except FileNotFoundError:
                self.logger.warning("Collector socket not found, retrying in 5 seconds...")
                time.sleep(5)
            except Exception as e:
                self.logger.error(f"Error connecting to collector: {e}")
                time.sleep(5)
            
            finally:
                if self.collector_socket:
                    self.collector_socket.close()
                    self.collector_socket = None

    def _process_syscall(self, syscall_data: Dict):
        """Process individual syscall event"""
        pid = syscall_data["pid"]
        syscall_name = syscall_data["syscall_name"]
        
        # Initialize PID tracking
        if pid not in self.pid_sequences:
            self.pid_sequences[pid] = deque(maxlen=self.sequence_length)
            self.predictions_cache[pid] = []
        
        # Add syscall to sequence
        self.pid_sequences[pid].append(syscall_name)
        
        # Log syscall for debugging
        self.logger.debug(f"PID {pid}: {syscall_name}")

    def _inference_loop(self):
        """Main inference loop"""
        self.logger.info("Starting inference loop...")
        
        while self.running:
            try:
                # Process all PIDs with sufficient syscalls
                for pid, sequence in list(self.pid_sequences.items()):
                    if len(sequence) >= self.sequence_length:
                        prediction = self._predict_sequence(list(sequence))
                        if prediction:
                            self._handle_prediction(pid, prediction)
                
                time.sleep(0.1)  # Small delay to prevent excessive CPU usage
                
            except Exception as e:
                self.logger.error(f"Error in inference loop: {e}")
                time.sleep(1)

    def _predict_sequence(self, sequence: List[str]) -> Optional[Dict]:
        """Predict if a syscall sequence is malicious"""
        if self.session is None:
            # Simulation mode - generate fake predictions
            return self._simulate_prediction(sequence)
            
        try:
            # Encode sequence
            encoded_sequence = self._encode_sequence(sequence)
            if encoded_sequence is None:
                return None
            
            # Prepare input
            input_tensor = np.array([encoded_sequence], dtype=np.int64)
            
            # Run inference
            input_name = self.session.get_inputs()[0].name
            output_name = self.session.get_outputs()[0].name
            
            result = self.session.run([output_name], {input_name: input_tensor})
            prediction_score = float(result[0][0])
            
            # Create prediction result
            prediction = {
                "sequence": sequence[-self.sequence_length:],
                "score": prediction_score,
                "is_malicious": prediction_score > self.config["threshold_malicious"],
                "confidence": abs(prediction_score - 0.5) * 2,  # Convert to 0-1 scale
                "timestamp": time.time()
            }
            
            return prediction
            
        except Exception as e:
            self.logger.error(f"Error in prediction: {e}")
            return None

    def _simulate_prediction(self, sequence: List[str]) -> Dict:
        """Simulate AI prediction for demo mode"""
        import random
        
        # Simple rule-based "AI" for demo
        malicious_patterns = ["chmod", "execve", "ptrace", "socket"]
        suspicious_count = sum(1 for syscall in sequence if syscall in malicious_patterns)
        
        # Generate realistic-looking prediction
        base_score = suspicious_count / len(sequence) if sequence else 0
        noise = random.uniform(-0.2, 0.2)
        prediction_score = max(0, min(1, base_score + noise))
        
        prediction = {
            "sequence": sequence[-self.sequence_length:],
            "score": prediction_score,
            "is_malicious": prediction_score > self.config["threshold_malicious"],
            "confidence": abs(prediction_score - 0.5) * 2,
            "timestamp": time.time(),
            "simulated": True
        }
        
        return prediction

    def _encode_sequence(self, sequence: List[str]) -> Optional[List[int]]:
        """Encode syscall sequence to integers"""
        try:
            # Take last sequence_length syscalls
            if len(sequence) > self.sequence_length:
                sequence = sequence[-self.sequence_length:]
            
            # Encode each syscall
            encoded = []
            for syscall in sequence:
                try:
                    # Try to encode syscall
                    encoded_syscall = self.syscall_encoder.transform([syscall])[0]
                    encoded.append(encoded_syscall)
                except ValueError:
                    # Unknown syscall, skip or use special token
                    self.logger.debug(f"Unknown syscall: {syscall}")
                    encoded.append(1)  # Use index 1 for unknown syscalls
            
            # Pad to sequence_length if needed
            while len(encoded) < self.sequence_length:
                encoded.insert(0, 0)  # Pad at beginning with 0
            
            return encoded
            
        except Exception as e:
            self.logger.error(f"Error encoding sequence: {e}")
            return None

    def _handle_prediction(self, pid: int, prediction: Dict):
        """Handle prediction result"""
        # Add to cache
        self.predictions_cache[pid].append(prediction)
        
        # Keep only last 10 predictions per PID
        if len(self.predictions_cache[pid]) > 10:
            self.predictions_cache[pid] = self.predictions_cache[pid][-10:]
        
        # Log prediction
        if prediction["is_malicious"]:
            self.logger.warning(
                f"MALICIOUS BEHAVIOR DETECTED - PID {pid}: "
                f"Score: {prediction['score']:.3f}, "
                f"Confidence: {prediction['confidence']:.3f}, "
                f"Sequence: {' -> '.join(prediction['sequence'][-5:])}"
            )
        else:
            self.logger.debug(
                f"Benign behavior - PID {pid}: Score: {prediction['score']:.3f}"
            )
        
        # Send to decision service if malicious and high confidence
        if (prediction["is_malicious"] and 
            prediction["confidence"] > self.decision_config["confidence_threshold"]):
            self._send_alert(pid, prediction)

    def _send_alert(self, pid: int, prediction: Dict):
        """Send alert to decision service"""
        try:
            alert_data = {
                "pid": pid,
                "prediction": prediction,
                "action_required": "rollback",
                "timestamp": time.time()
            }
            
            # Try to send via socket (non-blocking)
            try:
                if not self.decision_socket:
                    self.decision_socket = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                    self.decision_socket.connect(self.decision_config["alert_socket"])
                
                message = json.dumps(alert_data) + "\n"
                self.decision_socket.send(message.encode('utf-8'))
                
                self.logger.info(f"Alert sent for PID {pid}")
                
            except Exception as e:
                # If socket fails, log to file as backup
                self.logger.warning(f"Failed to send alert via socket: {e}")
                self._log_alert_to_file(alert_data)
                
        except Exception as e:
            self.logger.error(f"Error sending alert: {e}")

    def _log_alert_to_file(self, alert_data: Dict):
        """Log alert to file as backup"""
        try:
            alert_file = self.config["model_path"].parent / "alerts.json"
            with open(alert_file, 'a') as f:
                f.write(json.dumps(alert_data) + "\n")
            self.logger.info("Alert logged to file")
        except Exception as e:
            self.logger.error(f"Failed to log alert to file: {e}")

    def get_pid_predictions(self, pid: int) -> List[Dict]:
        """Get prediction history for a PID"""
        return self.predictions_cache.get(pid, [])

    def get_all_predictions(self) -> Dict[int, List[Dict]]:
        """Get all prediction data"""
        return self.predictions_cache.copy()

    def get_active_pids(self) -> List[int]:
        """Get list of actively monitored PIDs"""
        return list(self.pid_sequences.keys())

    def predict_single_sequence(self, sequence: List[str]) -> Optional[Dict]:
        """Predict a single sequence (for testing/CLI)"""
        if self.session is None:
            self.load_model()
        
        return self._predict_sequence(sequence)

def main():
    """Main entry point for standalone execution"""
    inference_engine = SyscallInferenceEngine()
    
    try:
        inference_engine.start()
        print("SHOSK Inference Engine started. Press Ctrl+C to stop.")
        
        # Keep main thread alive
        while inference_engine.running:
            time.sleep(1)
            
    except KeyboardInterrupt:
        print("\nShutdown requested...")
    finally:
        inference_engine.stop()

if __name__ == "__main__":
    main()