"""
SHOSK Logging Module
Centralized logging for all SHOSK components

Developer: Dharan & Project K Team
A product of Project K - github.com/dharan10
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
