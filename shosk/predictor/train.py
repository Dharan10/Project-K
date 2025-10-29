#!/usr/bin/env python3
"""
SHOSK AI Predictor - Training Module
PyTorch LSTM model for syscall sequence analysis and malicious behavior prediction

Developer: Dharan & Project K Team
A product of Project K - github.com/dharan10
"""

import os
import sys
import json
import time
import random
import numpy as np
from typing import List, Tuple, Dict
import torch
import torch.nn as nn
import torch.optim as optim
from torch.utils.data import Dataset, DataLoader
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder
import matplotlib.pyplot as plt

# Add parent directory to path for imports
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from config import PREDICTOR_CONFIG, SYSTEM_CONFIG
from logger import setup_logger

class SyscallSequenceDataset(Dataset):
    """Dataset for syscall sequences"""
    
    def __init__(self, sequences: List[List[str]], labels: List[int], 
                 syscall_encoder: LabelEncoder, max_length: int = 10):
        self.sequences = sequences
        self.labels = labels
        self.syscall_encoder = syscall_encoder
        self.max_length = max_length
        
    def __len__(self):
        return len(self.sequences)
    
    def __getitem__(self, idx):
        sequence = self.sequences[idx]
        label = self.labels[idx]
        
        # Encode syscalls to integers
        encoded_seq = [self.syscall_encoder.transform([syscall])[0] for syscall in sequence]
        
        # Pad or truncate to max_length
        if len(encoded_seq) < self.max_length:
            encoded_seq.extend([0] * (self.max_length - len(encoded_seq)))  # 0 = padding
        else:
            encoded_seq = encoded_seq[:self.max_length]
            
        return torch.tensor(encoded_seq, dtype=torch.long), torch.tensor(label, dtype=torch.float)

class SyscallLSTM(nn.Module):
    """LSTM model for syscall sequence classification"""
    
    def __init__(self, vocab_size: int, embedding_dim: int = 64, 
                 hidden_dim: int = 128, num_layers: int = 2, dropout: float = 0.3):
        super(SyscallLSTM, self).__init__()
        
        self.embedding_dim = embedding_dim
        self.hidden_dim = hidden_dim
        self.num_layers = num_layers
        
        # Embedding layer
        self.embedding = nn.Embedding(vocab_size, embedding_dim, padding_idx=0)
        
        # LSTM layers
        self.lstm = nn.LSTM(embedding_dim, hidden_dim, num_layers, 
                           batch_first=True, dropout=dropout if num_layers > 1 else 0)
        
        # Classification head
        self.dropout = nn.Dropout(dropout)
        self.classifier = nn.Sequential(
            nn.Linear(hidden_dim, hidden_dim // 2),
            nn.ReLU(),
            nn.Dropout(dropout),
            nn.Linear(hidden_dim // 2, 1),
            nn.Sigmoid()
        )
        
    def forward(self, x):
        # Embedding
        embedded = self.embedding(x)  # (batch_size, seq_len, embedding_dim)
        
        # LSTM
        lstm_out, (hidden, cell) = self.lstm(embedded)
        
        # Use last hidden state for classification
        last_hidden = hidden[-1]  # (batch_size, hidden_dim)
        
        # Classification
        output = self.dropout(last_hidden)
        output = self.classifier(output)
        
        return output.squeeze(1)  # (batch_size,)

class SyscallPredictor:
    """Main predictor class for training and inference"""
    
    def __init__(self):
        self.logger = setup_logger(__name__, "predictor")
        self.config = PREDICTOR_CONFIG
        
        # Model components
        self.model = None
        self.syscall_encoder = LabelEncoder()
        self.device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
        
        # Training history
        self.training_history = {
            "train_loss": [],
            "val_loss": [],
            "train_acc": [],
            "val_acc": []
        }
        
        self.logger.info(f"SyscallPredictor initialized on device: {self.device}")

    def generate_synthetic_data(self, num_samples: int = 10000) -> Tuple[List[List[str]], List[int]]:
        """Generate synthetic training data for demonstration"""
        self.logger.info(f"Generating {num_samples} synthetic training samples...")
        
        # Define syscall patterns
        benign_patterns = [
            ["read", "write", "close"],
            ["open", "read", "close"],
            ["stat", "open", "read", "write", "close"],
            ["mmap", "read", "munmap"],
            ["socket", "bind", "listen", "accept"],
            ["fork", "execve", "wait"],
            ["open", "mmap", "close"],
            ["read", "write", "lseek", "close"]
        ]
        
        malicious_patterns = [
            ["chmod", "execve", "unlink"],  # Permission change + execution + cleanup
            ["ptrace", "write", "kill"],  # Process injection
            ["socket", "connect", "sendto", "close"],  # Network exfiltration
            ["open", "read", "socket", "sendto"],  # Data exfiltration
            ["unlink", "rmdir", "unlink", "rmdir"],  # File destruction
            ["execve", "ptrace", "write", "execve"],  # Code injection
            ["chmod", "chown", "execve"],  # Privilege escalation
            ["socket", "bind", "listen", "accept", "sendto"]  # Backdoor
        ]
        
        sequences = []
        labels = []
        
        # Generate benign samples (70%)
        for _ in range(int(num_samples * 0.7)):
            # Choose base pattern
            base_pattern = random.choice(benign_patterns)
            
            # Add some noise
            noise_syscalls = ["stat", "fstat", "lstat", "brk", "mprotect", "access"]
            sequence = base_pattern.copy()
            
            # Randomly add noise syscalls
            for _ in range(random.randint(0, 3)):
                sequence.insert(random.randint(0, len(sequence)), random.choice(noise_syscalls))
            
            # Ensure sequence length is reasonable
            if len(sequence) > self.config["sequence_length"]:
                sequence = sequence[:self.config["sequence_length"]]
                
            sequences.append(sequence)
            labels.append(0)  # Benign
        
        # Generate malicious samples (30%)
        for _ in range(int(num_samples * 0.3)):
            # Choose base pattern
            base_pattern = random.choice(malicious_patterns)
            
            # Sometimes add benign syscalls to make it more realistic
            benign_noise = random.choice(benign_patterns)
            if random.random() < 0.3:
                sequence = benign_noise + base_pattern
            else:
                sequence = base_pattern.copy()
            
            # Ensure sequence length is reasonable
            if len(sequence) > self.config["sequence_length"]:
                sequence = sequence[:self.config["sequence_length"]]
                
            sequences.append(sequence)
            labels.append(1)  # Malicious
        
        self.logger.info(f"Generated {len(sequences)} sequences ({sum(labels)} malicious, {len(labels) - sum(labels)} benign)")
        return sequences, labels

    def prepare_data(self, sequences: List[List[str]], labels: List[int]) -> Tuple[DataLoader, DataLoader]:
        """Prepare data for training"""
        # Get all unique syscalls
        all_syscalls = set()
        for seq in sequences:
            all_syscalls.update(seq)
        
        # Fit syscall encoder (0 reserved for padding)
        syscall_list = ["<PAD>"] + sorted(list(all_syscalls))
        self.syscall_encoder.fit(syscall_list)
        
        self.logger.info(f"Vocabulary size: {len(syscall_list)}")
        
        # Split data
        train_sequences, val_sequences, train_labels, val_labels = train_test_split(
            sequences, labels, test_size=0.2, random_state=42, stratify=labels
        )
        
        # Create datasets
        train_dataset = SyscallSequenceDataset(
            train_sequences, train_labels, self.syscall_encoder, self.config["sequence_length"]
        )
        val_dataset = SyscallSequenceDataset(
            val_sequences, val_labels, self.syscall_encoder, self.config["sequence_length"]
        )
        
        # Create data loaders
        train_loader = DataLoader(
            train_dataset, batch_size=self.config["batch_size"], shuffle=True
        )
        val_loader = DataLoader(
            val_dataset, batch_size=self.config["batch_size"], shuffle=False
        )
        
        return train_loader, val_loader

    def create_model(self) -> nn.Module:
        """Create LSTM model"""
        vocab_size = len(self.syscall_encoder.classes_)
        
        model = SyscallLSTM(
            vocab_size=vocab_size,
            embedding_dim=self.config["embedding_dim"],
            hidden_dim=self.config["hidden_dim"],
            num_layers=self.config["num_layers"]
        )
        
        return model.to(self.device)

    def train_epoch(self, model: nn.Module, train_loader: DataLoader, 
                   optimizer: optim.Optimizer, criterion: nn.Module) -> Tuple[float, float]:
        """Train for one epoch"""
        model.train()
        total_loss = 0
        correct = 0
        total = 0
        
        for batch_sequences, batch_labels in train_loader:
            batch_sequences = batch_sequences.to(self.device)
            batch_labels = batch_labels.to(self.device)
            
            # Forward pass
            optimizer.zero_grad()
            outputs = model(batch_sequences)
            loss = criterion(outputs, batch_labels)
            
            # Backward pass
            loss.backward()
            optimizer.step()
            
            # Statistics
            total_loss += loss.item()
            predicted = (outputs > 0.5).float()
            total += batch_labels.size(0)
            correct += (predicted == batch_labels).sum().item()
        
        avg_loss = total_loss / len(train_loader)
        accuracy = correct / total
        
        return avg_loss, accuracy

    def validate(self, model: nn.Module, val_loader: DataLoader, criterion: nn.Module) -> Tuple[float, float]:
        """Validate model"""
        model.eval()
        total_loss = 0
        correct = 0
        total = 0
        
        with torch.no_grad():
            for batch_sequences, batch_labels in val_loader:
                batch_sequences = batch_sequences.to(self.device)
                batch_labels = batch_labels.to(self.device)
                
                outputs = model(batch_sequences)
                loss = criterion(outputs, batch_labels)
                
                total_loss += loss.item()
                predicted = (outputs > 0.5).float()
                total += batch_labels.size(0)
                correct += (predicted == batch_labels).sum().item()
        
        avg_loss = total_loss / len(val_loader)
        accuracy = correct / total
        
        return avg_loss, accuracy

    def train(self, sequences: List[List[str]], labels: List[int]):
        """Main training function"""
        self.logger.info("Starting model training...")
        
        # Prepare data
        train_loader, val_loader = self.prepare_data(sequences, labels)
        
        # Create model
        self.model = self.create_model()
        self.logger.info(f"Model created with {sum(p.numel() for p in self.model.parameters())} parameters")
        
        # Setup training
        criterion = nn.BCELoss()
        optimizer = optim.Adam(self.model.parameters(), lr=self.config["learning_rate"])
        scheduler = optim.lr_scheduler.ReduceLROnPlateau(optimizer, patience=5, factor=0.5)
        
        best_val_acc = 0
        patience_counter = 0
        
        # Training loop
        for epoch in range(self.config["epochs"]):
            # Train
            train_loss, train_acc = self.train_epoch(self.model, train_loader, optimizer, criterion)
            
            # Validate
            val_loss, val_acc = self.validate(self.model, val_loader, criterion)
            
            # Update scheduler
            scheduler.step(val_loss)
            
            # Save history
            self.training_history["train_loss"].append(train_loss)
            self.training_history["val_loss"].append(val_loss)
            self.training_history["train_acc"].append(train_acc)
            self.training_history["val_acc"].append(val_acc)
            
            # Early stopping
            if val_acc > best_val_acc:
                best_val_acc = val_acc
                patience_counter = 0
                # Save best model
                self.save_model("best_model.pth")
            else:
                patience_counter += 1
            
            # Log progress
            if epoch % 10 == 0 or epoch == self.config["epochs"] - 1:
                self.logger.info(
                    f"Epoch {epoch+1}/{self.config['epochs']}: "
                    f"Train Loss: {train_loss:.4f}, Train Acc: {train_acc:.4f}, "
                    f"Val Loss: {val_loss:.4f}, Val Acc: {val_acc:.4f}"
                )
            
            # Early stopping
            if patience_counter >= 10:
                self.logger.info(f"Early stopping at epoch {epoch+1}")
                break
        
        self.logger.info(f"Training completed. Best validation accuracy: {best_val_acc:.4f}")

    def save_model(self, filename: str):
        """Save model and encoder"""
        model_path = self.config["model_path"].parent / filename
        
        # Save PyTorch model
        torch.save({
            'model_state_dict': self.model.state_dict(),
            'syscall_encoder': self.syscall_encoder,
            'model_config': {
                'vocab_size': len(self.syscall_encoder.classes_),
                'embedding_dim': self.config["embedding_dim"],
                'hidden_dim': self.config["hidden_dim"],
                'num_layers': self.config["num_layers"],
                'sequence_length': self.config["sequence_length"]
            },
            'training_history': self.training_history
        }, model_path)
        
        self.logger.info(f"Model saved to {model_path}")

    def export_to_onnx(self):
        """Export model to ONNX format"""
        if self.model is None:
            self.logger.error("No model to export. Train model first.")
            return
        
        self.model.eval()
        
        # Create dummy input
        dummy_input = torch.randint(0, len(self.syscall_encoder.classes_), 
                                  (1, self.config["sequence_length"])).to(self.device)
        
        # Export to ONNX
        onnx_path = self.config["model_path"]
        torch.onnx.export(
            self.model,
            dummy_input,
            onnx_path,
            export_params=True,
            opset_version=11,
            do_constant_folding=True,
            input_names=['input'],
            output_names=['output'],
            dynamic_axes={'input': {0: 'batch_size'}, 'output': {0: 'batch_size'}}
        )
        
        # Save encoder separately
        encoder_path = self.config["model_path"].parent / "syscall_encoder.pkl"
        import pickle
        with open(encoder_path, 'wb') as f:
            pickle.dump(self.syscall_encoder, f)
        
        self.logger.info(f"Model exported to ONNX: {onnx_path}")
        self.logger.info(f"Encoder saved to: {encoder_path}")

    def plot_training_history(self):
        """Plot training history"""
        if not self.training_history["train_loss"]:
            self.logger.warning("No training history to plot")
            return
        
        fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(12, 4))
        
        # Loss plot
        ax1.plot(self.training_history["train_loss"], label="Train Loss")
        ax1.plot(self.training_history["val_loss"], label="Val Loss")
        ax1.set_title("Training Loss")
        ax1.set_xlabel("Epoch")
        ax1.set_ylabel("Loss")
        ax1.legend()
        
        # Accuracy plot
        ax2.plot(self.training_history["train_acc"], label="Train Acc")
        ax2.plot(self.training_history["val_acc"], label="Val Acc")
        ax2.set_title("Training Accuracy")
        ax2.set_xlabel("Epoch")
        ax2.set_ylabel("Accuracy")
        ax2.legend()
        
        plt.tight_layout()
        plot_path = self.config["model_path"].parent / "training_history.png"
        plt.savefig(plot_path)
        self.logger.info(f"Training history plot saved to {plot_path}")

def main():
    """Main training script"""
    predictor = SyscallPredictor()
    
    try:
        # Generate synthetic data
        sequences, labels = predictor.generate_synthetic_data(10000)
        
        # Train model
        predictor.train(sequences, labels)
        
        # Export to ONNX
        predictor.export_to_onnx()
        
        # Plot training history
        predictor.plot_training_history()
        
        print("Training completed successfully!")
        
    except Exception as e:
        predictor.logger.error(f"Training failed: {e}")
        raise

if __name__ == "__main__":
    main()