"""Core configuration module for Project RAKSHAK backend."""
from .config import BASE_DIR, WORKSPACE_DIR, logger, get_groq_client

__all__ = ["BASE_DIR", "WORKSPACE_DIR", "logger", "get_groq_client"]
