#!/usr/bin/env bash
set -euo pipefail

CC="${CC:-gcc}"
CFLAGS="-std=c99 -O2 -Wall -Wextra -Werror -Ic_core/include"
CORE_SRCS="c_core/src/ble_crypto.c c_core/src/ble_storage.c c_core/src/ble_gatt.c c_core/src/ble_commissioning.c c_core/src/ble_control.c"

echo "[build] Compiling object files..."
for src in $CORE_SRCS; do
    obj="${src%.c}.o"
    $CC $CFLAGS -fPIC -c "$src" -o "$obj"
done

echo "[build] Linking shared library c_core/libble_prov.so..."
$CC -shared -o c_core/libble_prov.so c_core/src/*.o

echo "[build] Building native C test runner..."
$CC $CFLAGS -o c_core/test_c_core $CORE_SRCS c_core/tests/test_c_core.c

echo "[build] Building ASan/UBSan test runner..."
$CC -std=c99 -O1 -g -Wall -Wextra -Werror -fsanitize=address,undefined -fno-omit-frame-pointer \
    -Ic_core/include -o c_core/test_c_core_asan $CORE_SRCS c_core/tests/test_c_core.c

echo "[build] Done."
