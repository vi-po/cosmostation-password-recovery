"""Core logic for offline BIP39 phrase validation and backup scanning."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from pathlib import Path
