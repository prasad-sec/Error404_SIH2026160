"""
Project RAKSHAK - Core Configuration & AI Client Setup
"""

import os
import logging
from pathlib import Path
from dotenv import load_dotenv
from groq import AsyncGroq
from typing import Optional

# Explicitly resolve directories and load environment variables
BASE_DIR = Path(__file__).resolve().parent.parent
WORKSPACE_DIR = BASE_DIR.parent

load_dotenv(BASE_DIR / ".env", override=True)
load_dotenv(WORKSPACE_DIR / ".env", override=True)
load_dotenv(override=True)

# Configure structured logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] [RAKSHAK-CORE] %(message)s"
)
logger = logging.getLogger("rakshak")


def get_groq_client() -> Optional[AsyncGroq]:
    """
    Dynamically loads GROQ_API_KEY from environment and returns an AsyncGroq instance.
    Returns None if the key is missing or unset.
    """
    load_dotenv(BASE_DIR / ".env", override=True)
    load_dotenv(WORKSPACE_DIR / ".env", override=True)
    key = os.environ.get("GROQ_API_KEY")
    if key and key.strip() and not key.strip().startswith("your_"):
        return AsyncGroq(api_key=key.strip())
    return None
