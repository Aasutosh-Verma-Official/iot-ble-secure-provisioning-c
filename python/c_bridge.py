"""
c_bridge.py - ctypes wrapper for c_core/libble_prov.so
Author: Aasutosh Verma
License: MIT
"""

from __future__ import annotations

import ctypes
import struct
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LIB_PATH = ROOT / "c_core" / "libble_prov.so"

# Device states (ble_device_state_t)
BLE_STATE_UNPROVISIONED = 0
BLE_STATE_COMMISSIONING = 1
BLE_STATE_OPERATIONAL = 2
BLE_STATE_LOCKED_OUT = 3
BLE_STATE_RESETTING = 4

STATE_NAMES = {
    BLE_STATE_UNPROVISIONED: "UNPROVISIONED",
    BLE_STATE_COMMISSIONING: "COMMISSIONING",
    BLE_STATE_OPERATIONAL: "OPERATIONAL",
    BLE_STATE_LOCKED_OUT: "LOCKED OUT",
    BLE_STATE_RESETTING: "RESETTING",
}

# GATT handles & ATT opcodes
BLE_ATT_OP_WRITE_REQ = 0x12
BLE_HDL_PROV_TX = 0x0011
BLE_HDL_PROV_RX = 0x0013
BLE_HDL_PROV_STATE = 0x0015
BLE_HDL_CTRL_CMD = 0x0021
BLE_HDL_CTRL_RESP = 0x0023
BLE_HDL_CTRL_RESUME = 0x0025

BLE_FRAG_BEGIN = 0x01
BLE_FRAG_CONT = 0x02
BLE_FRAG_END = 0x04
BLE_FRAG_SINGLE = BLE_FRAG_BEGIN | BLE_FRAG_END

# Control commands
BLE_CMD_SET_POWER = 0x01
BLE_CMD_SET_BRIGHTNESS = 0x02
BLE_CMD_GET_STATUS = 0x03
BLE_CMD_DECOMMISSION = 0x04

# Error codes
BLE_OK = 0
BLE_GATT_OK = 0
BLE_GATT_COMPLETE = 1
BLE_ERR_AUTH_FAILED = -4
BLE_ERR_LOCKED_OUT = -5
BLE_ERR_RATE_LIMITED = -6
BLE_CTRL_OK = 0
BLE_CTRL_ERR_REPLAY = -11
BLE_CTRL_ERR_TAMPER = -12
BLE_CTRL_ERR_DOWNGRADE = -13

# Exact C struct sizes & key field offsets (verified against gcc on x86_64)
SIZEOF_STORAGE = 852
OFF_STORAGE_WRITES = 840
OFF_STORAGE_ERASES = 844
OFF_STORAGE_RESETS = 848

SIZEOF_GATT = 980
OFF_GATT_MTU = 0
OFF_GATT_RX = 968
OFF_GATT_REJ = 972
OFF_GATT_REASM = 976

SIZEOF_COMM_DEV = 664
OFF_DEV_STATE = 0
OFF_DEV_FAILED = 376
OFF_DEV_LOCKOUT = 384

SIZEOF_COMM_PHONE = 520

SIZEOF_CTRL_DEV = 56
OFF_CTRL_PWR = 0
OFF_CTRL_BRI = 1
OFF_CTRL_EPOCH = 8
OFF_CTRL_ACCEPTED = 32

SIZEOF_CTRL_PHONE = 136
OFF_PCTRL_EPOCH = 4


def _load_lib() -> ctypes.CDLL:
    if not LIB_PATH.exists():
        raise FileNotFoundError(f"Shared library not found: {LIB_PATH}. Run build.sh first.")
    lib = ctypes.CDLL(str(LIB_PATH))

    c_vp = ctypes.c_void_p
    c_u8p = ctypes.c_char_p
    c_sz = ctypes.c_size_t
    c_szp = ctypes.POINTER(ctypes.c_size_t)
    c_u16 = ctypes.c_uint16
    c_u16p = ctypes.POINTER(ctypes.c_uint16)
    c_u32 = ctypes.c_uint32
    c_u64 = ctypes.c_uint64
    c_u8 = ctypes.c_uint8
    c_u8ptr = ctypes.POINTER(ctypes.c_uint8)
    c_int = ctypes.c_int

    # Crypto
    lib.ble_sha256.argtypes = [c_u8p, c_sz, c_u8p]
    lib.ble_hmac_sha256.argtypes = [c_u8p, c_sz, c_u8p, c_sz, c_u8p]
    lib.ble_hkdf_sha256.argtypes = [c_u8p, c_sz, c_u8p, c_sz, c_u8p, c_sz, c_u8p, c_sz]
    lib.ble_hkdf_sha256.restype = c_int
    lib.ble_pbkdf2_hmac_sha256.argtypes = [c_u8p, c_sz, c_u8p, c_sz, c_u32, c_u8p]
    lib.ble_aes128_ccm_encrypt.argtypes = [c_u8p, c_u8p, c_sz, c_u8p, c_sz, c_u8p, c_sz, c_u8p, c_u8p, c_sz]
    lib.ble_aes128_ccm_encrypt.restype = c_int
    lib.ble_aes128_ccm_decrypt.argtypes = [c_u8p, c_u8p, c_sz, c_u8p, c_sz, c_u8p, c_sz, c_u8p, c_sz, c_u8p]
    lib.ble_aes128_ccm_decrypt.restype = c_int
    lib.ble_x25519.argtypes = [c_u8p, c_u8p, c_u8p]
    lib.ble_x25519.restype = c_int
    lib.ble_x25519_public_key.argtypes = [c_u8p, c_u8p]
    lib.ble_x25519_public_key.restype = c_int

    # Storage
    lib.ble_storage_init.argtypes = [c_vp]

    # GATT
    lib.ble_gatt_init.argtypes = [c_vp]
    lib.ble_gatt_set_mtu.argtypes = [c_vp, c_u16, c_u16p]
    lib.ble_gatt_set_mtu.restype = c_int
    lib.ble_gatt_reset_reasm.argtypes = [c_vp]
    lib.ble_gatt_fragment_pdu.argtypes = [c_u16, c_u16, c_u8p, c_sz, c_u8p, c_sz, c_sz, c_u16p]
    lib.ble_gatt_fragment_pdu.restype = c_int
    lib.ble_gatt_process_att_frame.argtypes = [c_vp, c_u8p, c_sz, c_u16p, c_u8p, c_sz, c_szp]
    lib.ble_gatt_process_att_frame.restype = c_int

    # Commissioning
    lib.ble_comm_device_init.argtypes = [c_vp, c_vp, c_u16, c_u16, c_u64, c_u8p, c_u8p, c_u8p]
    lib.ble_comm_device_init.restype = c_int
    lib.ble_comm_phone_init.argtypes = [c_vp, c_u8p, c_u8p]
    lib.ble_comm_phone_build_att_req.argtypes = [c_vp, c_u8p, c_sz, c_szp]
    lib.ble_comm_phone_build_att_req.restype = c_int
    lib.ble_comm_device_handle_att_req.argtypes = [c_vp, c_u8p, c_sz, c_u8p, c_sz, c_szp]
    lib.ble_comm_device_handle_att_req.restype = c_int
    lib.ble_comm_phone_verify_att_resp.argtypes = [c_vp, c_u8p, c_sz]
    lib.ble_comm_phone_verify_att_resp.restype = c_int

    lib.ble_comm_phone_build_pake1.argtypes = [c_vp, c_u8p, c_sz, c_szp]
    lib.ble_comm_phone_build_pake1.restype = c_int
    lib.ble_comm_device_handle_pake1.argtypes = [c_vp, c_u64, c_u8p, c_sz, c_u8p, c_sz, c_szp]
    lib.ble_comm_device_handle_pake1.restype = c_int
    lib.ble_comm_phone_handle_pake2.argtypes = [c_vp, c_u8p, c_u8p, c_sz, c_u8p, c_sz, c_szp]
    lib.ble_comm_phone_handle_pake2.restype = c_int
    lib.ble_comm_device_handle_pake3.argtypes = [c_vp, c_u64, c_u8p, c_sz, c_u8p, c_sz, c_szp]
    lib.ble_comm_device_handle_pake3.restype = c_int
    lib.ble_comm_phone_verify_pake4.argtypes = [c_vp, c_u8p, c_sz]
    lib.ble_comm_phone_verify_pake4.restype = c_int

    lib.ble_comm_phone_build_wifi_cred.argtypes = [c_vp, c_u8p, c_u8p, c_u8p, c_sz, c_szp]
    lib.ble_comm_phone_build_wifi_cred.restype = c_int
    lib.ble_comm_device_handle_wifi_cred.argtypes = [c_vp, c_u8p, c_sz, c_u8p, c_sz, c_szp]
    lib.ble_comm_device_handle_wifi_cred.restype = c_int
    lib.ble_comm_phone_verify_wifi_ack.argtypes = [c_vp, c_u8p, c_sz]
    lib.ble_comm_phone_verify_wifi_ack.restype = c_int

    lib.ble_comm_phone_build_op_cred.argtypes = [c_vp, c_u64, c_u64, c_u32, c_u8p, c_u8p, c_sz, c_szp]
    lib.ble_comm_phone_build_op_cred.restype = c_int
    lib.ble_comm_device_handle_op_cred.argtypes = [c_vp, c_u8p, c_sz, c_u8p, c_sz, c_szp]
    lib.ble_comm_device_handle_op_cred.restype = c_int
    lib.ble_comm_phone_verify_op_ack.argtypes = [c_vp, c_u8p, c_sz]
    lib.ble_comm_phone_verify_op_ack.restype = c_int
    lib.ble_comm_device_factory_reset.argtypes = [c_vp]

    # Control
    lib.ble_control_device_bind.argtypes = [c_vp, c_vp]
    lib.ble_control_device_bind.restype = c_int
    lib.ble_control_phone_bind.argtypes = [c_vp, c_vp, c_u32, c_u8p]
    lib.ble_control_phone_encrypt_cmd.argtypes = [c_vp, c_u8, c_u8, c_u8p, c_sz, c_szp]
    lib.ble_control_phone_encrypt_cmd.restype = c_int
    lib.ble_control_device_handle_frame.argtypes = [c_vp, c_vp, c_u8p, c_sz, c_u8p, c_sz, c_szp]
    lib.ble_control_device_handle_frame.restype = c_int
    lib.ble_control_phone_decrypt_resp.argtypes = [c_vp, c_u8p, c_sz, c_u8ptr, c_u8ptr, c_u8ptr]
    lib.ble_control_phone_decrypt_resp.restype = c_int
    lib.ble_control_phone_build_resume_req.argtypes = [c_vp, c_u8p, c_sz, c_szp]
    lib.ble_control_phone_build_resume_req.restype = c_int
    lib.ble_control_device_handle_resume_req.argtypes = [c_vp, c_vp, c_u8p, c_sz, c_u8p, c_sz, c_szp]
    lib.ble_control_device_handle_resume_req.restype = c_int
    lib.ble_control_phone_handle_resume_resp.argtypes = [c_vp, c_u8p, c_sz]
    lib.ble_control_phone_handle_resume_resp.restype = c_int

    return lib


LIB = _load_lib()


# ---- Pythonic crypto helpers ----

def sha256(data: bytes) -> bytes:
    out = ctypes.create_string_buffer(32)
    LIB.ble_sha256(data, len(data), out)
    return out.raw


def hmac_sha256(key: bytes, data: bytes) -> bytes:
    out = ctypes.create_string_buffer(32)
    LIB.ble_hmac_sha256(key, len(key), data, len(data), out)
    return out.raw


def hkdf_sha256(salt: bytes, ikm: bytes, info: bytes, okm_len: int) -> bytes:
    out = ctypes.create_string_buffer(okm_len)
    rc = LIB.ble_hkdf_sha256(salt, len(salt), ikm, len(ikm), info, len(info), out, okm_len)
    if rc != 0:
        raise ValueError(f"HKDF failed with rc={rc}")
    return out.raw


def pbkdf2_hmac_sha256(password: bytes, salt: bytes, iterations: int) -> bytes:
    out = ctypes.create_string_buffer(32)
    LIB.ble_pbkdf2_hmac_sha256(password, len(password), salt, len(salt), iterations, out)
    return out.raw


def aes128_ccm_encrypt(key: bytes, nonce: bytes, aad: bytes, pt: bytes, tag_len: int = 16) -> tuple[bytes, bytes]:
    ct = ctypes.create_string_buffer(max(len(pt), 1))
    tag = ctypes.create_string_buffer(tag_len)
    rc = LIB.ble_aes128_ccm_encrypt(key, nonce, len(nonce), aad, len(aad), pt, len(pt), ct, tag, tag_len)
    if rc != 0:
        raise ValueError(f"AES-CCM encrypt failed with rc={rc}")
    return ct.raw[:len(pt)], tag.raw


def aes128_ccm_decrypt(key: bytes, nonce: bytes, aad: bytes, ct: bytes, tag: bytes) -> bytes | None:
    pt = ctypes.create_string_buffer(max(len(ct), 1))
    rc = LIB.ble_aes128_ccm_decrypt(key, nonce, len(nonce), aad, len(aad), ct, len(ct), tag, len(tag), pt)
    if rc != 0:
        return None
    return pt.raw[:len(ct)]


def x25519(scalar: bytes, u_coord: bytes) -> bytes | None:
    out = ctypes.create_string_buffer(32)
    rc = LIB.ble_x25519(out, scalar, u_coord)
    return out.raw if rc == 0 else None


def x25519_public_key(priv: bytes) -> bytes:
    out = ctypes.create_string_buffer(32)
    rc = LIB.ble_x25519_public_key(out, priv)
    if rc != 0:
        raise ValueError("X25519 public key failed")
    return out.raw


# ---- High-level C-backed Node & Phone objects ----

class CStorage:
    def __init__(self) -> None:
        self.buf = ctypes.create_string_buffer(SIZEOF_STORAGE)
        LIB.ble_storage_init(self.buf)

    @property
    def total_writes(self) -> int:
        return struct.unpack_from("<I", self.buf.raw, OFF_STORAGE_WRITES)[0]

    @property
    def total_erases(self) -> int:
        return struct.unpack_from("<I", self.buf.raw, OFF_STORAGE_ERASES)[0]

    @property
    def factory_resets(self) -> int:
        return struct.unpack_from("<I", self.buf.raw, OFF_STORAGE_RESETS)[0]


class CGattServer:
    def __init__(self, mtu: int = 23) -> None:
        self.buf = ctypes.create_string_buffer(SIZEOF_GATT)
        LIB.ble_gatt_init(self.buf)
        if mtu != 23:
            self.set_mtu(mtu)

    def set_mtu(self, req_mtu: int) -> int:
        neg = ctypes.c_uint16(0)
        rc = LIB.ble_gatt_set_mtu(self.buf, req_mtu, ctypes.byref(neg))
        if rc != 0:
            raise ValueError(f"MTU negotiation failed: {rc}")
        return neg.value

    @property
    def mtu(self) -> int:
        return struct.unpack_from("<H", self.buf.raw, OFF_GATT_MTU)[0]

    def fragment(self, handle: int, pdu: bytes, mtu: int | None = None) -> list[bytes]:
        m = self.mtu if mtu is None else mtu
        max_f = 32
        stride = 247
        out_frames = ctypes.create_string_buffer(max_f * stride)
        out_lens = (ctypes.c_uint16 * max_f)()
        nf = LIB.ble_gatt_fragment_pdu(handle, m, pdu, len(pdu), out_frames, max_f, stride, out_lens)
        if nf <= 0:
            raise ValueError(f"Fragmentation failed: {nf}")
        raw = out_frames.raw
        return [raw[i * stride : i * stride + out_lens[i]] for i in range(nf)]

    def process_frame(self, frame: bytes) -> tuple[int, int, bytes]:
        oh = ctypes.c_uint16(0)
        out_pdu = ctypes.create_string_buffer(512)
        out_len = ctypes.c_size_t(0)
        rc = LIB.ble_gatt_process_att_frame(
            self.buf, frame, len(frame), ctypes.byref(oh), out_pdu, 512, ctypes.byref(out_len)
        )
        return rc, oh.value, out_pdu.raw[: out_len.value]


class CSecureDevice:
    """Wraps ble_secure_storage_t + ble_gatt_server_t + ble_comm_device_t + ble_control_device_t."""

    def __init__(self, paa_root_key: bytes, setup_code: str, seed: bytes, mtu: int = 247,
                 vendor_id: int = 0xFFF1, product_id: int = 0x8001, device_id: int = 0x1020304050607080) -> None:
        self.storage = CStorage()
        self.gatt = CGattServer(mtu=mtu)
        self.comm_buf = ctypes.create_string_buffer(SIZEOF_COMM_DEV)
        self.ctrl_buf = ctypes.create_string_buffer(SIZEOF_CTRL_DEV)
        self.ctrl_bound = False
        rc = LIB.ble_comm_device_init(
            self.comm_buf, self.storage.buf, vendor_id, product_id, device_id,
            paa_root_key, setup_code.encode("ascii"), seed
        )
        if rc != 0:
            raise RuntimeError(f"ble_comm_device_init failed: {rc}")

    @property
    def state(self) -> int:
        return struct.unpack_from("<i", self.comm_buf.raw, OFF_DEV_STATE)[0]

    @property
    def state_name(self) -> str:
        return STATE_NAMES.get(self.state, "UNKNOWN")

    @property
    def failed_attempts(self) -> int:
        return struct.unpack_from("<I", self.comm_buf.raw, OFF_DEV_FAILED)[0]

    @property
    def lockout_until_ms(self) -> int:
        return struct.unpack_from("<Q", self.comm_buf.raw, OFF_DEV_LOCKOUT)[0]

    @property
    def power_on(self) -> int:
        return self.ctrl_buf.raw[OFF_CTRL_PWR]

    @property
    def brightness(self) -> int:
        return self.ctrl_buf.raw[OFF_CTRL_BRI]

    @property
    def session_epoch(self) -> int:
        return struct.unpack_from("<I", self.ctrl_buf.raw, OFF_CTRL_EPOCH)[0]

    def handle_att_req(self, pdu: bytes) -> tuple[int, bytes]:
        out = ctypes.create_string_buffer(256)
        ol = ctypes.c_size_t(0)
        rc = LIB.ble_comm_device_handle_att_req(self.comm_buf, pdu, len(pdu), out, 256, ctypes.byref(ol))
        return rc, out.raw[: ol.value]

    def handle_pake1(self, now_ms: int, pdu: bytes) -> tuple[int, bytes]:
        out = ctypes.create_string_buffer(256)
        ol = ctypes.c_size_t(0)
        rc = LIB.ble_comm_device_handle_pake1(self.comm_buf, now_ms, pdu, len(pdu), out, 256, ctypes.byref(ol))
        return rc, out.raw[: ol.value]

    def handle_pake3(self, now_ms: int, pdu: bytes) -> tuple[int, bytes]:
        out = ctypes.create_string_buffer(256)
        ol = ctypes.c_size_t(0)
        rc = LIB.ble_comm_device_handle_pake3(self.comm_buf, now_ms, pdu, len(pdu), out, 256, ctypes.byref(ol))
        return rc, out.raw[: ol.value]

    def handle_wifi_cred(self, pdu: bytes) -> tuple[int, bytes]:
        out = ctypes.create_string_buffer(256)
        ol = ctypes.c_size_t(0)
        rc = LIB.ble_comm_device_handle_wifi_cred(self.comm_buf, pdu, len(pdu), out, 256, ctypes.byref(ol))
        return rc, out.raw[: ol.value]

    def handle_op_cred(self, pdu: bytes) -> tuple[int, bytes]:
        out = ctypes.create_string_buffer(256)
        ol = ctypes.c_size_t(0)
        rc = LIB.ble_comm_device_handle_op_cred(self.comm_buf, pdu, len(pdu), out, 256, ctypes.byref(ol))
        if rc == BLE_OK:
            LIB.ble_control_device_bind(self.ctrl_buf, self.comm_buf)
            self.ctrl_bound = True
        return rc, out.raw[: ol.value]

    def handle_control_frame(self, frame: bytes) -> tuple[int, bytes]:
        out = ctypes.create_string_buffer(128)
        ol = ctypes.c_size_t(0)
        rc = LIB.ble_control_device_handle_frame(self.ctrl_buf, self.comm_buf, frame, len(frame), out, 128, ctypes.byref(ol))
        return rc, out.raw[: ol.value]

    def handle_resume_req(self, pdu: bytes) -> tuple[int, bytes]:
        out = ctypes.create_string_buffer(128)
        ol = ctypes.c_size_t(0)
        rc = LIB.ble_control_device_handle_resume_req(self.ctrl_buf, self.comm_buf, pdu, len(pdu), out, 128, ctypes.byref(ol))
        return rc, out.raw[: ol.value]

    def factory_reset(self) -> None:
        LIB.ble_comm_device_factory_reset(self.comm_buf)


class CPhoneCommissioner:
    def __init__(self, paa_root_key: bytes, seed: bytes) -> None:
        self.comm_buf = ctypes.create_string_buffer(SIZEOF_COMM_PHONE)
        self.ctrl_buf = ctypes.create_string_buffer(SIZEOF_CTRL_PHONE)
        LIB.ble_comm_phone_init(self.comm_buf, paa_root_key, seed)

    def build_att_req(self) -> bytes:
        out = ctypes.create_string_buffer(128)
        ol = ctypes.c_size_t(0)
        rc = LIB.ble_comm_phone_build_att_req(self.comm_buf, out, 128, ctypes.byref(ol))
        if rc != 0:
            raise RuntimeError(f"build_att_req: {rc}")
        return out.raw[: ol.value]

    def verify_att_resp(self, resp: bytes) -> int:
        return LIB.ble_comm_phone_verify_att_resp(self.comm_buf, resp, len(resp))

    def build_pake1(self) -> bytes:
        out = ctypes.create_string_buffer(128)
        ol = ctypes.c_size_t(0)
        rc = LIB.ble_comm_phone_build_pake1(self.comm_buf, out, 128, ctypes.byref(ol))
        if rc != 0:
            raise RuntimeError(f"build_pake1: {rc}")
        return out.raw[: ol.value]

    def handle_pake2(self, setup_code: str, resp: bytes) -> tuple[int, bytes]:
        out = ctypes.create_string_buffer(128)
        ol = ctypes.c_size_t(0)
        rc = LIB.ble_comm_phone_handle_pake2(self.comm_buf, setup_code.encode("ascii"), resp, len(resp), out, 128, ctypes.byref(ol))
        return rc, out.raw[: ol.value]

    def verify_pake4(self, resp: bytes) -> int:
        return LIB.ble_comm_phone_verify_pake4(self.comm_buf, resp, len(resp))

    def build_wifi_cred(self, ssid: str, psk: str) -> bytes:
        out = ctypes.create_string_buffer(256)
        ol = ctypes.c_size_t(0)
        rc = LIB.ble_comm_phone_build_wifi_cred(self.comm_buf, ssid.encode("utf-8"), psk.encode("utf-8"), out, 256, ctypes.byref(ol))
        if rc != 0:
            raise RuntimeError(f"build_wifi_cred: {rc}")
        return out.raw[: ol.value]

    def verify_wifi_ack(self, resp: bytes) -> int:
        return LIB.ble_comm_phone_verify_wifi_ack(self.comm_buf, resp, len(resp))

    def build_op_cred(self, fabric_id: int, node_id: int, session_id: int, op_master_key: bytes) -> bytes:
        out = ctypes.create_string_buffer(256)
        ol = ctypes.c_size_t(0)
        rc = LIB.ble_comm_phone_build_op_cred(self.comm_buf, fabric_id, node_id, session_id, op_master_key, out, 256, ctypes.byref(ol))
        if rc != 0:
            raise RuntimeError(f"build_op_cred: {rc}")
        return out.raw[: ol.value]

    def verify_op_ack(self, resp: bytes) -> int:
        return LIB.ble_comm_phone_verify_op_ack(self.comm_buf, resp, len(resp))

    def bind_control(self, session_id: int, seed: bytes) -> None:
        LIB.ble_control_phone_bind(self.ctrl_buf, self.comm_buf, session_id, seed)

    def encrypt_cmd(self, opcode: int, value: int) -> bytes:
        out = ctypes.create_string_buffer(128)
        ol = ctypes.c_size_t(0)
        rc = LIB.ble_control_phone_encrypt_cmd(self.ctrl_buf, opcode, value, out, 128, ctypes.byref(ol))
        if rc != 0:
            raise RuntimeError(f"encrypt_cmd: {rc}")
        return out.raw[: ol.value]

    def decrypt_resp(self, resp: bytes) -> tuple[int, int, int] | None:
        pwr = ctypes.c_uint8(0)
        bri = ctypes.c_uint8(0)
        st = ctypes.c_uint8(0)
        rc = LIB.ble_control_phone_decrypt_resp(self.ctrl_buf, resp, len(resp), ctypes.byref(pwr), ctypes.byref(bri), ctypes.byref(st))
        if rc != 0:
            return None
        return pwr.value, bri.value, st.value

    def build_resume_req(self) -> bytes:
        out = ctypes.create_string_buffer(128)
        ol = ctypes.c_size_t(0)
        rc = LIB.ble_control_phone_build_resume_req(self.ctrl_buf, out, 128, ctypes.byref(ol))
        if rc != 0:
            raise RuntimeError(f"build_resume_req: {rc}")
        return out.raw[: ol.value]

    def handle_resume_resp(self, resp: bytes) -> int:
        return LIB.ble_control_phone_handle_resume_resp(self.ctrl_buf, resp, len(resp))
