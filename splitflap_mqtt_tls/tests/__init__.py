"""Unit tests for the SplitFlap MQTT TLS add-on.

Run from the add-on directory:

    python3 -m unittest discover -s tests -v
"""

from __future__ import annotations

import sys
from pathlib import Path

ADDON_ROOT = Path(__file__).resolve().parents[1]
SHARE = ADDON_ROOT / "rootfs" / "usr" / "share" / "splitflap_mqtt_tls"
if str(SHARE) not in sys.path:
    sys.path.insert(0, str(SHARE))
