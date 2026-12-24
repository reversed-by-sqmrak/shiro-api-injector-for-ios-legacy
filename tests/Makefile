CC ?= cc
BUILD ?= ../build/host
SOURCES := $(wildcard ../core/*/*.c)
INCLUDES := -Icore $(addprefix -I,$(wildcard ../core/*)) -I../common
CFLAGS := -std=c99 -D_POSIX_C_SOURCE=200809L -D_DEFAULT_SOURCE -O2 -g -Wall -Wextra -Werror -Wshadow -Wstrict-prototypes -Wmissing-prototypes -Wno-unused-parameter $(INCLUDES) $(OPT)
OBJ := $(patsubst ../%.c,$(BUILD)/%.o,$(SOURCES))
TESTS := $(patsubst core/%.c,$(BUILD)/%,$(wildcard core/test_*.c))
.PHONY: test sanitize
test: $(TESTS)
	@set -e; for t in $(TESTS); do echo "$$t"; $$t; done
sanitize:
	$(MAKE) BUILD=../build/asan OPT='-O1 -fsanitize=address,undefined -fno-omit-frame-pointer' test
$(BUILD)/%.o: ../%.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -MMD -MP -c $< -o $@
$(BUILD)/test_%: core/test_%.c $(OBJ) core/test_util.h
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $< $(OBJ) -lpthread -lssl -lcrypto -lm -o $@
-include $(OBJ:.o=.d)
.SECONDARY: $(OBJ)
