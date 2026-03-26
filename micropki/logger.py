import logging
import sys
from pathlib import Path


def setup_logging(log_file: str = None, verbose: bool = False):
    logger = logging.getLogger("micropki")
    logger.setLevel(logging.DEBUG if verbose else logging.INFO)

    logger.handlers.clear()

    formatter = logging.Formatter(
        fmt='%(asctime)s | %(levelname)-8s | %(message)s',
        datefmt='%Y-%m-%d %H:%M:%S'
    )

    if log_file:
        log_path = Path(log_file)
        log_path.parent.mkdir(parents=True, exist_ok=True)
        handler = logging.FileHandler(log_file, mode='a')
        handler.setFormatter(formatter)
        logger.addHandler(handler)
    else:
        handler = logging.StreamHandler(sys.stderr)
        handler.setFormatter(formatter)
        logger.addHandler(handler)

    return logger


def get_logger():
    return logging.getLogger("micropki")