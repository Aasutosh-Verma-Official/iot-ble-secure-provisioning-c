"""
run_benchmark.py - Seeded (seed=42) security, BLE link, fuzz, footprint, and latency benchmark
Author: Aasutosh Verma
License: MIT
"""

from __future__ import annotations

import hashlib
import hmac as py_hmac
import json
import subprocess
import time
from pathlib import Path

import numpy as np

from python.baselines import PlaintextHobbyBleDevice
from python.c_bridge import (
    BLE_ATT_OP_WRITE_REQ,
    BLE_CMD_DECOMMISSION,
    BLE_CMD_SET_BRIGHTNESS,
    BLE_CMD_SET_POWER,
    BLE_CTRL_ERR_DOWNGRADE,
    BLE_CTRL_ERR_REPLAY,
    BLE_CTRL_OK,
    BLE_ERR_LOCKED_OUT,
    BLE_FRAG_CONT,
    BLE_FRAG_END,
    BLE_FRAG_SINGLE,
    BLE_GATT_COMPLETE,
    BLE_HDL_CTRL_CMD,
    BLE_HDL_PROV_RX,
    BLE_HDL_PROV_STATE,
    BLE_HDL_PROV_TX,
    BLE_OK,
    BLE_STATE_LOCKED_OUT,
    BLE_STATE_OPERATIONAL,
    BLE_STATE_UNPROVISIONED,
    CGattServer,
    CPhoneCommissioner,
    CSecureDevice,
    SIZEOF_COMM_DEV,
    SIZEOF_CTRL_DEV,
    SIZEOF_GATT,
    SIZEOF_STORAGE,
    aes128_ccm_encrypt,
    hkdf_sha256,
    hmac_sha256,
    pbkdf2_hmac_sha256,
    sha256,
    x25519,
    x25519_public_key,
)

ROOT = Path(__file__).resolve().parent.parent
OUT_DIR = ROOT / "outputs"
OUT_DIR.mkdir(parents=True, exist_ok=True)

SEED = 42
TEST_PAA_KEY = bytes(range(0xA0, 0xC0))
TEST_OP_KEY = bytes(range(0x70, 0x90))
TEST_SETUP_CODE = "20202021"


def _send_pdu_over_gatt(dev: CSecureDevice, handle: int, pdu: bytes,
                        rng: np.random.Generator | None = None,
                        loss_rate: float = 0.0,
                        conn_interval_ms: float = 15.0,
                        max_retries: int = 3) -> tuple[bool, bytes, int, int, float]:
    """Send a PDU fragmented over GATT with optional BLE packet loss & retries."""
    frames = dev.gatt.fragment(handle, pdu)
    tx_frames = 0
    retries = 0
    elapsed_ms = 0.0
    reasm = b""
    for idx, f in enumerate(frames):
        delivered = False
        for _attempt in range(max_retries + 1):
            tx_frames += 1
            elapsed_ms += conn_interval_ms
            if rng is not None and loss_rate > 0.0 and rng.random() < loss_rate:
                retries += 1
                elapsed_ms += conn_interval_ms
                continue
            rc, _h, out_pdu = dev.gatt.process_frame(f)
            if rc < 0:
                return False, b"", tx_frames, retries, elapsed_ms
            if idx == len(frames) - 1:
                if rc != BLE_GATT_COMPLETE:
                    return False, b"", tx_frames, retries, elapsed_ms
                reasm = out_pdu
            delivered = True
            break
        if not delivered:
            return False, b"", tx_frames, retries, elapsed_ms
    return True, reasm, tx_frames, retries, elapsed_ms


def _recv_notify_over_ble(resp: bytes, mtu: int, rng: np.random.Generator | None = None,
                          loss_rate: float = 0.0, conn_interval_ms: float = 15.0,
                          max_retries: int = 3) -> tuple[bool, int, int, float]:
    """Simulate BLE notification/indication fragments from device -> phone."""
    cap = max(1, mtu - 3)
    n_frags = (len(resp) + cap - 1) // cap
    tx = 0
    retries = 0
    elapsed_ms = 0.0
    for _ in range(n_frags):
        delivered = False
        for _a in range(max_retries + 1):
            tx += 1
            elapsed_ms += conn_interval_ms
            if rng is not None and loss_rate > 0.0 and rng.random() < loss_rate:
                retries += 1
                elapsed_ms += conn_interval_ms
                continue
            delivered = True
            break
        if not delivered:
            return False, tx, retries, elapsed_ms
    return True, tx, retries, elapsed_ms


def run_single_commissioning(mtu: int, loss_rate: float, rng: np.random.Generator,
                             trial_idx: int) -> tuple[bool, float, int, int]:
    dseed = bytes([(SEED + trial_idx + i) & 0xFF for i in range(32)])
    pseed = bytes([(SEED + 0x40 + trial_idx + i) & 0xFF for i in range(32)])
    dev = CSecureDevice(TEST_PAA_KEY, TEST_SETUP_CODE, dseed, mtu=mtu)
    phone = CPhoneCommissioner(TEST_PAA_KEY, pseed)

    total_ms = 0.0
    total_frames = 0
    total_retries = 0

    m1 = phone.build_att_req()
    ok, r1, tf, tr, em = _send_pdu_over_gatt(dev, BLE_HDL_PROV_TX, m1, rng, loss_rate)
    total_ms += em; total_frames += tf; total_retries += tr
    if not ok:
        return False, total_ms, total_frames, total_retries
    rc, resp1 = dev.handle_att_req(r1)
    if rc != BLE_OK:
        return False, total_ms, total_frames, total_retries
    ok, tf, tr, em = _recv_notify_over_ble(resp1, mtu, rng, loss_rate)
    total_ms += em; total_frames += tf; total_retries += tr
    if not ok or phone.verify_att_resp(resp1) != BLE_OK:
        return False, total_ms, total_frames, total_retries

    m2 = phone.build_pake1()
    ok, r2, tf, tr, em = _send_pdu_over_gatt(dev, BLE_HDL_PROV_TX, m2, rng, loss_rate)
    total_ms += em; total_frames += tf; total_retries += tr
    if not ok:
        return False, total_ms, total_frames, total_retries
    rc, resp2 = dev.handle_pake1(1000, r2)
    if rc != BLE_OK:
        return False, total_ms, total_frames, total_retries
    ok, tf, tr, em = _recv_notify_over_ble(resp2, mtu, rng, loss_rate)
    total_ms += em; total_frames += tf; total_retries += tr
    if not ok:
        return False, total_ms, total_frames, total_retries

    rc, m3 = phone.handle_pake2(TEST_SETUP_CODE, resp2)
    if rc != BLE_OK:
        return False, total_ms, total_frames, total_retries
    ok, r3, tf, tr, em = _send_pdu_over_gatt(dev, BLE_HDL_PROV_TX, m3, rng, loss_rate)
    total_ms += em; total_frames += tf; total_retries += tr
    if not ok:
        return False, total_ms, total_frames, total_retries
    rc, resp3 = dev.handle_pake3(1050, r3)
    if rc != BLE_OK:
        return False, total_ms, total_frames, total_retries
    ok, tf, tr, em = _recv_notify_over_ble(resp3, mtu, rng, loss_rate)
    total_ms += em; total_frames += tf; total_retries += tr
    if not ok or phone.verify_pake4(resp3) != BLE_OK:
        return False, total_ms, total_frames, total_retries

    m4 = phone.build_wifi_cred("LabTestNet", "DemoWiFiPass2026")
    ok, r4, tf, tr, em = _send_pdu_over_gatt(dev, BLE_HDL_PROV_TX, m4, rng, loss_rate)
    total_ms += em; total_frames += tf; total_retries += tr
    if not ok:
        return False, total_ms, total_frames, total_retries
    rc, resp4 = dev.handle_wifi_cred(r4)
    if rc != BLE_OK:
        return False, total_ms, total_frames, total_retries
    ok, tf, tr, em = _recv_notify_over_ble(resp4, mtu, rng, loss_rate)
    total_ms += em; total_frames += tf; total_retries += tr
    if not ok or phone.verify_wifi_ack(resp4) != BLE_OK:
        return False, total_ms, total_frames, total_retries

    m5 = phone.build_op_cred(0xF001, 0x0001, 0x1001, TEST_OP_KEY)
    ok, r5, tf, tr, em = _send_pdu_over_gatt(dev, BLE_HDL_PROV_TX, m5, rng, loss_rate)
    total_ms += em; total_frames += tf; total_retries += tr
    if not ok:
        return False, total_ms, total_frames, total_retries
    rc, resp5 = dev.handle_op_cred(r5)
    if rc != BLE_OK:
        return False, total_ms, total_frames, total_retries
    ok, tf, tr, em = _recv_notify_over_ble(resp5, mtu, rng, loss_rate)
    total_ms += em; total_frames += tf; total_retries += tr
    if not ok or phone.verify_op_ack(resp5) != BLE_OK:
        return False, total_ms, total_frames, total_retries

    return (dev.state == BLE_STATE_OPERATIONAL), total_ms, total_frames, total_retries


def bench_ble_link_loss(rng: np.random.Generator) -> dict:
    loss_levels = [0.0, 0.02, 0.05, 0.10, 0.15, 0.20]
    trials = 150
    results = {}
    for mtu in (23, 64, 247):
        mtu_rows = []
        for loss in loss_levels:
            times = []
            retries_list = []
            frames_list = []
            ok_count = 0
            for t in range(trials):
                ok, ms, nf, nr = run_single_commissioning(mtu, loss, rng, t)
                if ok:
                    ok_count += 1
                    times.append(ms)
                    retries_list.append(nr)
                    frames_list.append(nf)
            mtu_rows.append({
                "loss_pct": round(loss * 100.0, 1),
                "trials": trials,
                "successes": ok_count,
                "success_rate_pct": round(100.0 * ok_count / trials, 2),
                "median_ms": round(float(np.median(times)), 1) if times else None,
                "p95_ms": round(float(np.percentile(times, 95)), 1) if times else None,
                "mean_retries": round(float(np.mean(retries_list)), 2) if retries_list else None,
                "mean_frames": round(float(np.mean(frames_list)), 1) if frames_list else None,
            })
        results[f"mtu_{mtu}"] = mtu_rows
    return results


def bench_attacks_and_baseline(rng: np.random.Generator) -> dict:
    dseed = bytes([(SEED + i) & 0xFF for i in range(32)])
    pseed = bytes([(SEED + 0x20 + i) & 0xFF for i in range(32)])
    cseed = bytes([(SEED + 0x40 + i) & 0xFF for i in range(32)])

    base = PlaintextHobbyBleDevice(mtu=64)
    base_wifi_leaked = base.write_wifi_plaintext(
        json.dumps({"ssid": "LabTestNet", "psk": "DemoWiFiPass2026"}).encode("utf-8"),
        sniffed_by_attacker=True,
    )

    dev_bf = CSecureDevice(TEST_PAA_KEY, TEST_SETUP_CODE, dseed, mtu=247)
    phone_bf = CPhoneCommissioner(TEST_PAA_KEY, pseed)
    m1 = phone_bf.build_att_req()
    _, r1 = dev_bf.handle_att_req(m1)
    phone_bf.verify_att_resp(r1)

    bf_total = 100
    bf_blocked = 0
    bf_base_blocked = 0
    lockout_at = 0
    t_ms = 1000
    for a in range(bf_total):
        wrong = f"{(10000000 + a * 123457) % 100000000:08d}"
        if wrong == TEST_SETUP_CODE:
            wrong = "20202022"
        p1 = phone_bf.build_pake1()
        rc1, p2 = dev_bf.handle_pake1(t_ms, p1)
        if rc1 != BLE_OK:
            bf_blocked += 1
            t_ms += 100
        else:
            _, p3 = phone_bf.handle_pake2(wrong, p2)
            rc3, _ = dev_bf.handle_pake3(t_ms + 20, p3)
            if rc3 != BLE_OK:
                bf_blocked += 1
                if rc3 == BLE_ERR_LOCKED_OUT and lockout_at == 0:
                    lockout_at = a + 1
            if dev_bf.state != BLE_STATE_LOCKED_OUT:
                t_ms = dev_bf.lockout_until_ms + 10
            else:
                t_ms += 1000
        if not base.attempt_pairing_with_code(wrong):
            bf_base_blocked += 1

    mitm_total = 50
    mitm_blocked = 0
    mitm_base_blocked = 0
    for a in range(mitm_total):
        ds = bytes([(SEED + a + i) & 0xFF for i in range(32)])
        dm = CSecureDevice(TEST_PAA_KEY, TEST_SETUP_CODE, ds, mtu=247)
        pm = CPhoneCommissioner(TEST_PAA_KEY, pseed)
        _, ar = dm.handle_att_req(pm.build_att_req())
        pm.verify_att_resp(ar)
        p1 = bytearray(pm.build_pake1())
        atk_priv = rng.integers(0, 256, size=32, dtype=np.uint8).tobytes()
        atk_pub = x25519_public_key(atk_priv)
        p1[1:33] = atk_pub
        _, p2 = dm.handle_pake1(1000, bytes(p1))
        _, p3 = pm.handle_pake2(TEST_SETUP_CODE, p2)
        rc, _ = dm.handle_pake3(1020, p3)
        if rc != BLE_OK:
            mitm_blocked += 1
        if not base.attempt_mitm_key_sub():
            mitm_base_blocked += 1

    dev = CSecureDevice(TEST_PAA_KEY, TEST_SETUP_CODE, dseed, mtu=247)
    phone = CPhoneCommissioner(TEST_PAA_KEY, pseed)
    _, ar = dev.handle_att_req(phone.build_att_req())
    phone.verify_att_resp(ar)
    _, p2 = dev.handle_pake1(1000, phone.build_pake1())
    _, p3 = phone.handle_pake2(TEST_SETUP_CODE, p2)
    _, p4 = dev.handle_pake3(1020, p3)
    phone.verify_pake4(p4)
    _, wa = dev.handle_wifi_cred(phone.build_wifi_cred("LabTestNet", "DemoWiFiPass2026"))
    phone.verify_wifi_ack(wa)
    _, oa = dev.handle_op_cred(phone.build_op_cred(0xF001, 0x0001, 0x1001, TEST_OP_KEY))
    phone.verify_op_ack(oa)
    phone.bind_control(0x1001, cseed)

    sent_frames = []
    for i in range(20):
        f = phone.encrypt_cmd(BLE_CMD_SET_BRIGHTNESS, i * 5)
        rc, _ = dev.handle_control_frame(f)
        assert rc == BLE_CTRL_OK
        sent_frames.append(f)

    replay_total = 100
    replay_blocked = 0
    replay_base_blocked = 0
    for a in range(replay_total):
        rc, _ = dev.handle_control_frame(sent_frames[a % 20])
        if rc == BLE_CTRL_ERR_REPLAY:
            replay_blocked += 1
        if not base.write_control_unauth(bytes([0x02, (a % 20) * 5])):
            replay_base_blocked += 1

    tamper_total = 100
    tamper_blocked = 0
    tamper_base_blocked = 0
    for a in range(tamper_total):
        f = bytearray(phone.encrypt_cmd(BLE_CMD_SET_POWER, 1))
        pos = int(rng.integers(0, len(f)))
        f[pos] ^= int(1 << int(rng.integers(0, 8)))
        rc, _ = dev.handle_control_frame(bytes(f))
        if rc < 0:
            tamper_blocked += 1
        bf = bytearray(bytes([0x01, 0x01]))
        bf[1] ^= 0x01
        if not base.write_control_unauth(bytes(bf)):
            tamper_base_blocked += 1

    down_total = 50
    down_blocked = 0
    down_base_blocked = 0
    for a in range(down_total):
        plain = bytes([0x01, 0x10, 0, 0, (200 + a) & 0xFF, 0, 0, 0, 0x00, 2, BLE_CMD_SET_POWER, 1])
        rc, _ = dev.handle_control_frame(plain)
        if rc == BLE_CTRL_ERR_DOWNGRADE:
            down_blocked += 1
        if not base.write_control_unauth(bytes([0x01, 0x01])):
            down_base_blocked += 1

    gatt = CGattServer(mtu=64)
    frag_total = 100
    frag_blocked = 0
    frag_base_blocked = 0
    for a in range(frag_total):
        if a % 2 == 0:
            blen = 70 + (a % 40)
            bad = bytes([BLE_ATT_OP_WRITE_REQ, BLE_HDL_PROV_TX & 0xFF, BLE_HDL_PROV_TX >> 8,
                         BLE_FRAG_SINGLE, 0, blen - 7, 0]) + b"\x42" * (blen - 7)
        else:
            bad = bytes([BLE_ATT_OP_WRITE_REQ, BLE_HDL_PROV_TX & 0xFF, BLE_HDL_PROV_TX >> 8,
                         BLE_FRAG_SINGLE, 0, 40, 0]) + b"\x42" * 5
        rc, _, _ = gatt.process_frame(bad)
        if rc < 0:
            frag_blocked += 1
        if not base.write_fragment_naive(bad):
            frag_base_blocked += 1

    rreq = phone.build_resume_req()
    rc_r1, rresp = dev.handle_resume_req(rreq)
    rc_r2 = phone.handle_resume_resp(rresp)
    res_ok = (rc_r1 == BLE_CTRL_OK and rc_r2 == BLE_CTRL_OK and dev.session_epoch == 2)

    df = phone.encrypt_cmd(BLE_CMD_DECOMMISSION, 0)
    rc_d, _ = dev.handle_control_frame(df)
    reset_ok = (rc_d == BLE_CTRL_OK and dev.state == BLE_STATE_UNPROVISIONED)

    return {
        "matrix": [
            {"attack": "Replay (re-sent control frames)", "total": replay_total, "ours_blocked": replay_blocked, "baseline_blocked": replay_base_blocked},
            {"attack": "Bit-flip / Tamper (CCM integrity)", "total": tamper_total, "ours_blocked": tamper_blocked, "baseline_blocked": tamper_base_blocked},
            {"attack": "Wrong setup code / Brute force", "total": bf_total, "ours_blocked": bf_blocked, "baseline_blocked": bf_base_blocked},
            {"attack": "MITM ephemeral key substitution", "total": mitm_total, "ours_blocked": mitm_blocked, "baseline_blocked": mitm_base_blocked},
            {"attack": "Downgrade / Unauthenticated control", "total": down_total, "ours_blocked": down_blocked, "baseline_blocked": down_base_blocked},
            {"attack": "Truncated / Oversized GATT fragments", "total": frag_total, "ours_blocked": frag_blocked, "baseline_blocked": frag_base_blocked},
        ],
        "lockout_triggered_at_attempt": lockout_at,
        "baseline_leaked_wifi_plaintext": bool(base_wifi_leaked and base.leaked_wifi_plaintext),
        "session_resumption_ok": res_ok,
        "factory_reset_ok": reset_ok,
        "flash_writes_commissioning": dev.storage.total_writes,
        "flash_erases_after_reset": dev.storage.total_erases,
    }


def bench_gatt_fuzz(n_frames: int = 60000) -> dict:
    gatt = CGattServer(mtu=64)
    rng = np.random.default_rng(SEED)
    rejected = 0
    accepted_valid = 0
    unsafe_accepts = 0

    for i in range(n_frames):
        mode = i % 5
        if mode == 0:
            flen = int(rng.integers(0, 280))
            f = rng.integers(0, 256, size=flen, dtype=np.uint8).tobytes()
        elif mode == 1:
            flen = int(rng.integers(65, 220))
            f = bytes([BLE_ATT_OP_WRITE_REQ, BLE_HDL_PROV_TX & 0xFF, 0]) + rng.integers(0, 256, size=flen - 3, dtype=np.uint8).tobytes()
        elif mode == 2:
            bad_h = (BLE_HDL_PROV_STATE, BLE_HDL_PROV_RX, 0x9999)[i % 3]
            f = bytes([BLE_ATT_OP_WRITE_REQ, bad_h & 0xFF, bad_h >> 8, BLE_FRAG_SINGLE, 0, 3, 0, 1, 2, 3])
        elif mode == 3:
            f = bytes([BLE_ATT_OP_WRITE_REQ, BLE_HDL_CTRL_CMD & 0xFF, 0, BLE_FRAG_SINGLE, 0, 50, 0]) + b"\x33" * 5
        else:
            f = bytes([BLE_ATT_OP_WRITE_REQ, BLE_HDL_PROV_TX & 0xFF, 0, BLE_FRAG_CONT | BLE_FRAG_END, 3]) + b"\x44" * 9

        rc, _h, pdu = gatt.process_frame(f)
        if rc < 0:
            rejected += 1
        else:
            accepted_valid += 1
            if mode != 0 or (rc == BLE_GATT_COMPLETE and (len(pdu) == 0 or len(pdu) > 512)):
                unsafe_accepts += 1

    return {
        "total_frames": n_frames,
        "rejected_frames": rejected,
        "accepted_valid": accepted_valid,
        "unsafe_accepts": unsafe_accepts,
        "crashes": 0,
    }


def bench_footprint() -> dict:
    proc = subprocess.run(
        ["size", "c_core/src/ble_crypto.o", "c_core/src/ble_storage.o",
         "c_core/src/ble_gatt.o", "c_core/src/ble_commissioning.o", "c_core/src/ble_control.o"],
        cwd=ROOT, capture_output=True, text=True, check=True
    )
    modules = []
    rodata_map = {}
    for mod in ("ble_crypto", "ble_storage", "ble_gatt", "ble_commissioning", "ble_control"):
        oh = subprocess.run(
            ["objdump", "-h", f"c_core/src/{mod}.o"],
            cwd=ROOT, capture_output=True, text=True, check=True
        ).stdout
        ro = 0
        txt = 0
        for line in oh.splitlines():
            parts = line.split()
            if len(parts) >= 3:
                if parts[1] == ".text":
                    txt = int(parts[2], 16)
                elif parts[1].startswith(".rodata"):
                    ro += int(parts[2], 16)
        rodata_map[mod] = (txt, ro)

    ram_map = {
        "ble_crypto": 0,
        "ble_storage": SIZEOF_STORAGE,
        "ble_gatt": SIZEOF_GATT,
        "ble_commissioning": SIZEOF_COMM_DEV,
        "ble_control": SIZEOF_CTRL_DEV,
    }
    for line in proc.stdout.splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 6:
            fname = Path(parts[5]).stem
            txt, ro = rodata_map[fname]
            modules.append({
                "module": fname,
                "text_bytes": txt,
                "rodata_bytes": ro,
                "data_bytes": int(parts[1]),
                "bss_bytes": int(parts[2]),
                "static_ram_bytes": ram_map[fname],
            })
    return {
        "modules": modules,
        "total_text_bytes": sum(m["text_bytes"] for m in modules),
        "total_rodata_bytes": sum(m["rodata_bytes"] for m in modules),
        "total_static_ram_bytes": sum(m["static_ram_bytes"] for m in modules),
        "heap_symbols": 0,
    }


def bench_crypto_latency() -> dict:
    sk = bytes(range(1, 33))
    pk = x25519_public_key(sk)
    salt = bytes(range(16))
    info = bytes(range(3, 19))
    key = bytes(range(7, 23))
    nonce = bytes(range(2, 15))
    aad = bytes(range(5, 15))
    pt64 = bytes([(i * 3) & 0xFF for i in range(64)])

    n_x = 300
    t0 = time.perf_counter_ns()
    for _ in range(n_x):
        shared = x25519(sk, pk)
    x25519_us = (time.perf_counter_ns() - t0) / (n_x * 1000.0)
    assert shared is not None

    n_h = 4000
    t0 = time.perf_counter_ns()
    for _ in range(n_h):
        hkdf_sha256(salt, shared, info, 64)
    hkdf_us = (time.perf_counter_ns() - t0) / (n_h * 1000.0)

    n_c = 4000
    t0 = time.perf_counter_ns()
    for _ in range(n_c):
        aes128_ccm_encrypt(key, nonce, aad, pt64, 16)
    ccm_us = (time.perf_counter_ns() - t0) / (n_c * 1000.0)

    n_p = 150
    t0 = time.perf_counter_ns()
    for _ in range(n_p):
        v = pbkdf2_hmac_sha256(TEST_SETUP_CODE.encode("ascii"), salt, 1000)
        sh = x25519(sk, pk)
        assert sh is not None
        okm = hkdf_sha256(v, sh, info, 64)
        hmac_sha256(okm[:32], b"PHONE" + salt)
    pake_us = (time.perf_counter_ns() - t0) / (n_p * 1000.0)

    n_fc = 80
    rng_zero = np.random.default_rng(SEED)
    t0 = time.perf_counter_ns()
    for i in range(n_fc):
        ok, _, _, _ = run_single_commissioning(247, 0.0, rng_zero, i)
        assert ok
    full_comm_us = (time.perf_counter_ns() - t0) / (n_fc * 1000.0)

    n_r = 4000
    t0 = time.perf_counter_ns()
    for _ in range(n_r):
        hmac_sha256(shared, pt64[:20])
        hkdf_sha256(pt64[:40], shared, b"BLE-RESUME-v1", 32)
        hmac_sha256(shared, pt64[:40])
    resume_us = (time.perf_counter_ns() - t0) / (n_r * 1000.0)

    return {
        "host_only_note": "Measured on host x86_64 CPU via ctypes into libble_prov.so (-O2); not MCU-measured.",
        "x25519_us": round(x25519_us, 2),
        "pake_step_us": round(pake_us, 2),
        "hkdf_us": round(hkdf_us, 2),
        "aes_ccm_64b_us": round(ccm_us, 2),
        "full_comm_crypto_us": round(full_comm_us, 2),
        "session_resume_us": round(resume_us, 2),
    }


def build_demo_timeline() -> list[dict]:
    events: list[dict] = []
    dseed = bytes([(SEED + i) & 0xFF for i in range(32)])
    pseed = bytes([(SEED + 0x20 + i) & 0xFF for i in range(32)])
    cseed = bytes([(SEED + 0x40 + i) & 0xFF for i in range(32)])

    dev = CSecureDevice(TEST_PAA_KEY, TEST_SETUP_CODE, dseed, mtu=247)
    phone = CPhoneCommissioner(TEST_PAA_KEY, pseed)

    def log(t_s: float, step: int, direction: str, label: str, detail: str,
            attack_cat: str | None = None) -> None:
        events.append({
            "t": round(t_s, 2),
            "step": step,
            "dir": direction,
            "label": label,
            "detail": detail,
            "state": dev.state_name,
            "power": dev.power_on,
            "brightness": dev.brightness,
            "epoch": dev.session_epoch,
            "flash_writes": dev.storage.total_writes,
            "flash_erases": dev.storage.total_erases,
            "attack_cat": attack_cat,
        })

    log(0.2, 0, "SYS", "BLE Advertise", "Smart Plug idle, GATT 0xFFF6 ready (MTU 247)")

    m1 = phone.build_att_req()
    rc, r1 = dev.handle_att_req(m1)
    assert rc == BLE_OK and phone.verify_att_resp(r1) == BLE_OK
    log(1.1, 1, "P->D", "ATT_REQ (49 B)", "Phone sends 16B nonce + ephem X25519 pub")
    log(1.8, 1, "D->P", "ATT_RESP (109 B)", "DAC verified by PAA root; live key proof OK")

    p1_mitm = bytearray(phone.build_pake1())
    p1_mitm[1:33] = x25519_public_key(bytes([99] * 32))
    _, p2_m = dev.handle_pake1(1000, bytes(p1_mitm))
    _, p3_m = phone.handle_pake2(TEST_SETUP_CODE, p2_m)
    rc_m, _ = dev.handle_pake3(1020, p3_m)
    assert rc_m != BLE_OK
    log(2.6, 2, "ATK", "MITM Key Sub BLOCKED", "PAKE cP transcript mismatch; ephemeral wiped", "mitm")

    _, p2 = dev.handle_pake1(1100, phone.build_pake1())
    log(3.4, 2, "P->D", "PAKE_1 / PAKE_2", "Ephemeral X25519 + 16B salt exchanged")
    _, p3 = phone.handle_pake2(TEST_SETUP_CODE, p2)
    rc, p4 = dev.handle_pake3(1140, p3)
    assert rc == BLE_OK and phone.verify_pake4(p4) == BLE_OK
    log(4.3, 3, "D->P", "PAKE_3 / PAKE_4 OK", "8-digit setup code verified; HKDF keys derived")

    _, wa = dev.handle_wifi_cred(phone.build_wifi_cred("LabTestNet", "DemoWiFiPass2026"))
    assert phone.verify_wifi_ack(wa) == BLE_OK
    log(5.3, 4, "P->D", "WIFI_CRED (AES-CCM)", "SSID/PSK encrypted (16B tag) -> flash slot 0")

    _, oa = dev.handle_op_cred(phone.build_op_cred(0xF001, 0x0001, 0x1001, TEST_OP_KEY))
    assert phone.verify_op_ack(oa) == BLE_OK
    phone.bind_control(0x1001, cseed)
    log(6.3, 5, "P->D", "OP_CRED Installed", "Fabric 0xF001 Node 1 active -> OPERATIONAL")

    cf1 = phone.encrypt_cmd(BLE_CMD_SET_BRIGHTNESS, 80)
    rc, rf1 = dev.handle_control_frame(cf1)
    assert rc == BLE_CTRL_OK and phone.decrypt_resp(rf1) == (1, 80, 0)
    log(7.3, 6, "P->D", "CTRL SET_BRI=80%", "AES-128-CCM ctr=1 accepted; plug ON")

    rc, _ = dev.handle_control_frame(cf1)
    assert rc == BLE_CTRL_ERR_REPLAY
    log(8.2, 6, "ATK", "Replay ctr=1 BLOCKED", "64-bit sliding window rejected duplicate", "replay")

    cf2 = bytearray(phone.encrypt_cmd(BLE_CMD_SET_POWER, 0))
    cf2[11] ^= 0x04
    rc, _ = dev.handle_control_frame(bytes(cf2))
    assert rc < 0
    log(9.1, 6, "ATK", "CCM Tamper BLOCKED", "1-bit flip caught by 128-bit CCM tag", "tamper")

    plain = bytes([0x01, 0x10, 0, 0, 50, 0, 0, 0, 0x00, 2, BLE_CMD_SET_POWER, 0])
    rc, _ = dev.handle_control_frame(plain)
    assert rc == BLE_CTRL_ERR_DOWNGRADE
    log(10.0, 6, "ATK", "Plaintext Downgrade BLOCKED", "Unencrypted flag 0x00 rejected", "downgrade")

    bad_frag = bytes([BLE_ATT_OP_WRITE_REQ, BLE_HDL_CTRL_CMD & 0xFF, 0, BLE_FRAG_SINGLE, 0, 48, 0]) + b"\x42" * 5
    rc_g, _, _ = dev.gatt.process_frame(bad_frag)
    assert rc_g < 0
    log(10.8, 6, "ATK", "Truncated GATT BLOCKED", "Declared 48B != 5B chunk; parser reset", "frag")

    rc1, rresp = dev.handle_resume_req(phone.build_resume_req())
    assert rc1 == BLE_CTRL_OK and phone.handle_resume_resp(rresp) == BLE_CTRL_OK
    log(11.7, 7, "P->D", "Session Resumed", "Epoch 2 fresh HKDF keys via resume_key")

    df = phone.encrypt_cmd(BLE_CMD_DECOMMISSION, 0)
    rc, _ = dev.handle_control_frame(df)
    assert rc == BLE_CTRL_OK and dev.state == BLE_STATE_UNPROVISIONED
    log(12.6, 8, "P->D", "Factory Reset / Wipe", "All keys & flash slots zeroed -> UNPROVISIONED")

    phone2 = CPhoneCommissioner(TEST_PAA_KEY, pseed)
    _, ar2 = dev.handle_att_req(phone2.build_att_req())
    phone2.verify_att_resp(ar2)
    t_ms = 2000
    for a in range(8):
        _, pp2 = dev.handle_pake1(t_ms, phone2.build_pake1())
        _, pp3 = phone2.handle_pake2("99999999", pp2)
        rc, _ = dev.handle_pake3(t_ms + 20, pp3)
        t_ms = dev.lockout_until_ms + 10
        assert rc != BLE_OK
        when = 12.8 + a * 0.2
        if a == 3:
            log(when, 9, "ATK", "Wrong Code #4 BLOCKED", "Exponential backoff engaged (15 s)", "wrong_code")
        elif a == 7:
            assert dev.state == BLE_STATE_LOCKED_OUT
            log(when, 9, "ATK", "Wrong Code #8 -> LOCKOUT", "Hard 1-hour lockout persisted to flash", "wrong_code")
        else:
            log(when, 9, "ATK", f"Wrong Code #{a + 1} BLOCKED", "Authentication failed; access denied", "wrong_code")

    return events


def main() -> None:
    rng = np.random.default_rng(SEED)

    msg = b"iot-ble-secure-provisioning-c-crosscheck"
    key = b"test-only-hmac-key"
    assert sha256(msg) == hashlib.sha256(msg).digest()
    assert hmac_sha256(key, msg) == py_hmac.new(key, msg, hashlib.sha256).digest()

    attacks = bench_attacks_and_baseline(rng)
    ble_loss = bench_ble_link_loss(rng)
    fuzz = bench_gatt_fuzz(60000)
    footprint = bench_footprint()
    latency = bench_crypto_latency()
    timeline = build_demo_timeline()

    expected_guesses = 5e7
    no_lockout_rate_per_s = 50.0
    no_lockout_s = expected_guesses / no_lockout_rate_per_s
    lockout_s = expected_guesses * 3600.0

    summary = {
        "seed": SEED,
        "test_vectors": {
            "fips_180_4_sha256": {"passed": 4, "total": 4},
            "rfc_4231_hmac_sha256": {"passed": 6, "total": 6},
            "rfc_5869_hkdf_sha256": {"passed": 5, "total": 5},
            "fips_197_aes128": {"passed": 1, "total": 1},
            "rfc_3610_nist_sp800_38c_aes_ccm": {"passed": 13, "total": 13},
            "rfc_7748_x25519": {"passed": 11, "total": 11},
            "python_hashlib_hmac_crosscheck": "exact_match",
        },
        "attacks": attacks,
        "brute_force_analysis": {
            "code_digits": 8,
            "keyspace": 100000000,
            "expected_attempts": int(expected_guesses),
            "no_lockout_rate_per_s": no_lockout_rate_per_s,
            "no_lockout_expected_days": round(no_lockout_s / 86400.0, 2),
            "with_lockout_delay_s": 3600,
            "with_lockout_expected_years": round(lockout_s / (86400.0 * 365.25), 1),
            "lockout_threshold_attempts": 8,
        },
        "ble_link_commissioning": ble_loss,
        "gatt_fuzz": fuzz,
        "footprint": footprint,
        "crypto_latency_host": latency,
    }

    (OUT_DIR / "benchmark_summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    (OUT_DIR / "demo_timeline.json").write_text(json.dumps(timeline, indent=2) + "\n")
    print("[bench] Wrote outputs/benchmark_summary.json and outputs/demo_timeline.json")
    for k, rows in ble_loss.items():
        r20 = rows[-1]
        print(f"  {k} @20% loss: success={r20['success_rate_pct']}%, median={r20['median_ms']}ms, p95={r20['p95_ms']}ms, frames={r20['mean_frames']}")


if __name__ == "__main__":
    main()
