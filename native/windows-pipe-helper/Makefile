# Reproducible cross-compile of the Windows zero-port named-pipe helper (AG-CR-185).
CC ?= x86_64-w64-mingw32-gcc
OUT_DIR ?= bin
OUT ?= $(OUT_DIR)/bcm-win-pipe-helper.exe
CFLAGS ?= -O2 -Wall -Wextra -Werror -fno-ident -D_WIN32_WINNT=0x0601
LDFLAGS ?= -Wl,--no-insert-timestamp -ladvapi32 -lkernel32

.PHONY: all clean sha256

all: $(OUT)

$(OUT): bcm_win_pipe_helper.c
	mkdir -p $(OUT_DIR)
	$(CC) $(CFLAGS) -o $(OUT) bcm_win_pipe_helper.c $(LDFLAGS)

sha256: $(OUT)
	sha256sum $(OUT) > $(OUT_DIR)/bcm-win-pipe-helper.exe.sha256
	cat $(OUT_DIR)/bcm-win-pipe-helper.exe.sha256

clean:
	rm -rf $(OUT_DIR)
