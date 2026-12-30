"""
baselines.py - Fair insecure hobby-device BLE baseline for comparison
Author: Aasutosh Verma
License: MIT

Models a typical hobby ESP32/nRF52 BLE smart plug that:
1. Accepts a plaintext JSON write of Wi-Fi credentials on a writable GATT characteristic
   (no attestation, no PAKE, no setup-code check, no encryption).
2. Exposes an unauthenticated control characteristic (e.g., 2-byte opcode+value)
   with no replay protection, no message authentication tag, and minimal length checks.
"""

from __future__ import annotations

import json


class PlaintextHobbyBleDevice:
    """Typical hobby BLE device: plaintext Wi-Fi write + unauthenticated control."""

    def __init__(self, mtu: int = 64) -> None:
        self.mtu = mtu
        self.provisioned = False
        self.ssid = ""
        self.psk = ""
        self.power_on = 0
        self.brightness = 0
        self.leaked_wifi_plaintext = False

    def write_wifi_plaintext(self, payload: bytes, sniffed_by_attacker: bool = False) -> bool:
        """Accepts plaintext JSON Wi-Fi credentials from any BLE client."""
        try:
            obj = json.loads(payload.decode("utf-8"))
            if "ssid" in obj and "psk" in obj:
                self.ssid = str(obj["ssid"])
                self.psk = str(obj["psk"])
                self.provisioned = True
                if sniffed_by_attacker:
                    self.leaked_wifi_plaintext = True
                return True
        except Exception:
            return False
        return False

    def attempt_pairing_with_code(self, _code: str) -> bool:
        """No setup code or PAKE check: any nearby client pairs immediately."""
        return True

    def attempt_mitm_key_sub(self) -> bool:
        """No key exchange or attestation: MITM succeeds silently."""
        return True

    def write_control_unauth(self, frame: bytes) -> bool:
        """Accepts any 2+ byte command with no encryption, no MAC, and no replay counter."""
        if len(frame) < 2:
            return False
        opcode = frame[0]
        val = frame[1]
        if opcode == 0x01:
            self.power_on = 1 if val else 0
            return True
        if opcode == 0x02:
            self.brightness = min(100, val)
            return True
        # Even corrupted / bit-flipped frames with valid opcode/value are blindly accepted
        return True

    def write_fragment_naive(self, frame: bytes) -> bool:
        """Naive hobby parser: only rejects empty frames; accepts oversized/truncated writes."""
        if len(frame) == 0:
            return False
        # Typical hobby firmware copies up to buffer cap or ignores total_len mismatch
        return True
