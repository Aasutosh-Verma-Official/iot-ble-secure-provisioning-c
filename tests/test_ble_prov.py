"""
test_ble_prov.py - Python/C cross-checks, protocol E2E, attack defense, and JSON consistency tests
Author: Aasutosh Verma
License: MIT
"""

from __future__ import annotations

import hashlib
import hmac
import json
from pathlib import Path

import pytest

from python.baselines import PlaintextHobbyBleDevice
from python.c_bridge import (
    BLE_ATT_OP_WRITE_REQ,
    BLE_CMD_DECOMMISSION,
    BLE_CMD_SET_BRIGHTNESS,
    BLE_CMD_SET_POWER,
    BLE_CTRL_ERR_DOWNGRADE,
    BLE_CTRL_ERR_REPLAY,
    BLE_CTRL_ERR_TAMPER,
    BLE_CTRL_OK,
    BLE_ERR_AUTH_FAILED,
    BLE_ERR_LOCKED_OUT,
    BLE_FRAG_SINGLE,
    BLE_GATT_COMPLETE,
    BLE_HDL_PROV_TX,
    BLE_OK,
    BLE_STATE_LOCKED_OUT,
    BLE_STATE_OPERATIONAL,
    BLE_STATE_UNPROVISIONED,
    CGattServer,
    CPhoneCommissioner,
    CSecureDevice,
    aes128_ccm_decrypt,
    aes128_ccm_encrypt,
    hkdf_sha256,
    hmac_sha256,
    pbkdf2_hmac_sha256,
    sha256,
    x25519,
    x25519_public_key,
)

ROOT = Path(__file__).resolve().parent.parent
TEST_PAA_KEY = bytes(range(0xA0, 0xC0))
TEST_OP_KEY = bytes(range(0x70, 0x90))


def test_sha256_matches_python_hashlib() -> None:
    samples = [b"", b"abc", b"BLE Matter-style provisioning test", bytes(range(256)) * 4]
    for s in samples:
        assert sha256(s) == hashlib.sha256(s).digest()


def test_hmac_sha256_matches_python_hmac() -> None:
    for key in (b"short", b"K" * 64, b"L" * 131):
        for msg in (b"", b"test payload", bytes(range(100))):
            assert hmac_sha256(key, msg) == hmac.new(key, msg, hashlib.sha256).digest()


def test_pbkdf2_matches_python_hashlib() -> None:
    pw = b"20202021"
    salt = bytes(range(16))
    assert pbkdf2_hmac_sha256(pw, salt, 1000) == hashlib.pbkdf2_hmac("sha256", pw, salt, 1000, dklen=32)


def test_rfc5869_hkdf_vector1() -> None:
    ikm = b"\x0b" * 22
    salt = bytes.fromhex("000102030405060708090a0b0c")
    info = bytes.fromhex("f0f1f2f3f4f5f6f7f8f9")
    expected = bytes.fromhex(
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
    )
    assert hkdf_sha256(salt, ikm, info, 42) == expected


def test_rfc3610_aes128_ccm_vector1_and_tamper() -> None:
    key = bytes.fromhex("C0C1C2C3C4C5C6C7C8C9CACBCCCDCECF")
    nonce = bytes.fromhex("00000003020100A0A1A2A3A4A5")
    aad = bytes.fromhex("0001020304050607")
    pt = bytes.fromhex("08090A0B0C0D0E0F101112131415161718191A1B1C1D1E")
    ct, tag = aes128_ccm_encrypt(key, nonce, aad, pt, tag_len=8)
    assert ct == bytes.fromhex("588C979A61C663D2F066D0C2C0F989806D5F6B61DAC384")
    assert tag == bytes.fromhex("17E8D12CFDF926E0")
    assert aes128_ccm_decrypt(key, nonce, aad, ct, tag) == pt

    bad_tag = bytes([tag[0] ^ 0x01]) + tag[1:]
    assert aes128_ccm_decrypt(key, nonce, aad, ct, bad_tag) is None


def test_rfc7748_x25519_dh_exchange() -> None:
    a_priv = bytes.fromhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
    b_priv = bytes.fromhex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
    a_pub = x25519_public_key(a_priv)
    b_pub = x25519_public_key(b_priv)
    assert a_pub == bytes.fromhex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
    assert b_pub == bytes.fromhex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
    k1 = x25519(a_priv, b_pub)
    k2 = x25519(b_priv, a_pub)
    assert k1 == k2 == bytes.fromhex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")
    assert x25519(a_priv, b"\x00" * 32) is None


@pytest.mark.parametrize("mtu", [23, 64, 247])
def test_gatt_fragmentation_and_reassembly(mtu: int) -> None:
    srv = CGattServer(mtu=mtu)
    pdu = bytes([(i * 13 + 7) & 0xFF for i in range(180)])
    frames = srv.fragment(BLE_HDL_PROV_TX, pdu)
    reasm = b""
    for idx, f in enumerate(frames):
        rc, handle, out = srv.process_frame(f)
        if idx < len(frames) - 1:
            assert rc == 0
        else:
            assert rc == BLE_GATT_COMPLETE
            assert handle == BLE_HDL_PROV_TX
            reasm = out
    assert reasm == pdu


def test_gatt_rejects_oversized_and_truncated() -> None:
    srv = CGattServer(mtu=64)
    oversized = bytes([BLE_ATT_OP_WRITE_REQ, BLE_HDL_PROV_TX & 0xFF, 0, BLE_FRAG_SINGLE, 0, 70, 0]) + b"\x11" * 70
    rc, _, _ = srv.process_frame(oversized)
    assert rc < 0

    truncated = bytes([BLE_ATT_OP_WRITE_REQ, BLE_HDL_PROV_TX & 0xFF, 0, BLE_FRAG_SINGLE, 0, 40, 0]) + b"\x22" * 5
    rc2, _, _ = srv.process_frame(truncated)
    assert rc2 < 0


def test_full_commissioning_control_resumption_and_reset() -> None:
    dev = CSecureDevice(TEST_PAA_KEY, "20202021", bytes(range(32)), mtu=247)
    phone = CPhoneCommissioner(TEST_PAA_KEY, bytes(range(32, 64)))

    _, r1 = dev.handle_att_req(phone.build_att_req())
    assert phone.verify_att_resp(r1) == BLE_OK
    _, p2 = dev.handle_pake1(1000, phone.build_pake1())
    rc, p3 = phone.handle_pake2("20202021", p2)
    assert rc == BLE_OK
    rc, p4 = dev.handle_pake3(1020, p3)
    assert rc == BLE_OK and phone.verify_pake4(p4) == BLE_OK
    _, wa = dev.handle_wifi_cred(phone.build_wifi_cred("LabTestNet", "DemoWiFiPass2026"))
    assert phone.verify_wifi_ack(wa) == BLE_OK
    _, oa = dev.handle_op_cred(phone.build_op_cred(0xF001, 0x0001, 0x1001, TEST_OP_KEY))
    assert phone.verify_op_ack(oa) == BLE_OK
    assert dev.state == BLE_STATE_OPERATIONAL

    phone.bind_control(0x1001, bytes(range(64, 96)))
    f1 = phone.encrypt_cmd(BLE_CMD_SET_BRIGHTNESS, 65)
    rc, resp = dev.handle_control_frame(f1)
    assert rc == BLE_CTRL_OK
    assert phone.decrypt_resp(resp) == (1, 65, 0)

    # Replay rejected
    rc_rep, _ = dev.handle_control_frame(f1)
    assert rc_rep == BLE_CTRL_ERR_REPLAY

    # Tamper rejected
    tampered = bytearray(phone.encrypt_cmd(BLE_CMD_SET_POWER, 0))
    tampered[10] ^= 0x01
    rc_tmp, _ = dev.handle_control_frame(bytes(tampered))
    assert rc_tmp == BLE_CTRL_ERR_TAMPER

    # Downgrade rejected
    plain = bytes([0x01, 0x10, 0, 0, 99, 0, 0, 0, 0x00, 2, BLE_CMD_SET_POWER, 0])
    rc_dwn, _ = dev.handle_control_frame(plain)
    assert rc_dwn == BLE_CTRL_ERR_DOWNGRADE

    # Session resumption
    rc_r1, rresp = dev.handle_resume_req(phone.build_resume_req())
    assert rc_r1 == BLE_CTRL_OK and phone.handle_resume_resp(rresp) == BLE_CTRL_OK
    assert dev.session_epoch == 2

    # Authenticated decommission -> factory reset
    df = phone.encrypt_cmd(BLE_CMD_DECOMMISSION, 0)
    rc_dec, _ = dev.handle_control_frame(df)
    assert rc_dec == BLE_CTRL_OK
    assert dev.state == BLE_STATE_UNPROVISIONED
    assert dev.storage.factory_resets == 1
    assert dev.storage.total_erases >= 3


def test_wrong_setup_code_lockout_and_baseline_comparison() -> None:
    dev = CSecureDevice(TEST_PAA_KEY, "20202021", bytes(range(32)), mtu=247)
    phone = CPhoneCommissioner(TEST_PAA_KEY, bytes(range(32, 64)))
    _, r1 = dev.handle_att_req(phone.build_att_req())
    assert phone.verify_att_resp(r1) == BLE_OK

    t_ms = 1000
    for _ in range(8):
        rc1, p2 = dev.handle_pake1(t_ms, phone.build_pake1())
        assert rc1 == BLE_OK
        _, p3 = phone.handle_pake2("99999999", p2)
        rc3, _ = dev.handle_pake3(t_ms + 10, p3)
        assert rc3 in (BLE_ERR_AUTH_FAILED, BLE_ERR_LOCKED_OUT)
        t_ms = dev.lockout_until_ms + 10
    assert dev.state == BLE_STATE_LOCKED_OUT

    # Fair insecure baseline accepts plaintext Wi-Fi and unauthenticated control
    base = PlaintextHobbyBleDevice()
    assert base.write_wifi_plaintext(b'{"ssid":"LabTestNet","psk":"DemoWiFiPass2026"}', sniffed_by_attacker=True)
    assert base.leaked_wifi_plaintext is True
    assert base.write_control_unauth(bytes([0x01, 0x01])) is True


def test_benchmark_summary_json_consistent() -> None:
    summary = json.loads((ROOT / "outputs" / "benchmark_summary.json").read_text())
    assert summary["seed"] == 42
    assert summary["gatt_fuzz"]["total_frames"] >= 50000
    assert summary["gatt_fuzz"]["unsafe_accepts"] == 0
    assert summary["gatt_fuzz"]["crashes"] == 0
    assert summary["footprint"]["heap_symbols"] == 0
    for row in summary["attacks"]["matrix"]:
        assert row["ours_blocked"] == row["total"]
        assert row["baseline_blocked"] == 0
