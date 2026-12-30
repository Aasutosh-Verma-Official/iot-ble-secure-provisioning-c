CC ?= gcc
CFLAGS = -std=c99 -O2 -Wall -Wextra -Werror -Ic_core/include
CORE_SRCS = c_core/src/ble_crypto.c c_core/src/ble_storage.c c_core/src/ble_gatt.c c_core/src/ble_commissioning.c c_core/src/ble_control.c

.PHONY: all test asan clean

all: c_core/libble_prov.so c_core/test_c_core

c_core/libble_prov.so: $(CORE_SRCS)
	@bash build.sh

c_core/test_c_core: $(CORE_SRCS) c_core/tests/test_c_core.c
	$(CC) $(CFLAGS) -o $@ $(CORE_SRCS) c_core/tests/test_c_core.c

test: c_core/test_c_core
	./c_core/test_c_core

asan:
	$(CC) -std=c99 -O1 -g -Wall -Wextra -Werror -fsanitize=address,undefined -fno-omit-frame-pointer -Ic_core/include -o c_core/test_c_core_asan $(CORE_SRCS) c_core/tests/test_c_core.c
	./c_core/test_c_core_asan

clean:
	rm -f c_core/src/*.o c_core/libble_prov.so c_core/test_c_core c_core/test_c_core_asan
