CC ?= cc
CFLAGS ?= -O2
ALL_CFLAGS = -std=c11 -Wall -Wextra $(CFLAGS)
LDLIBS = -lm
UNAME := $(shell uname -s)
ifeq ($(UNAME),Linux)
LDLIBS += -ldl -lpthread
endif

# The commit being built, "+" if it has local changes. `scannito update` compares it with GitHub.
SC_COMMIT ?= $(shell test -e .git && { git rev-parse HEAD && { git diff --quiet HEAD -- src third_party Makefile || echo +; }; } 2>/dev/null | tr -d '\n')

OBJ = $(patsubst src/%.c,build/%.o,$(wildcard src/*.c)) build/sqlite3.o build/miniz.o

scannito: $(OBJ)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $(OBJ) $(LDLIBS)

build/%.o: src/%.c $(wildcard src/*.h) | build
	$(CC) $(ALL_CFLAGS) -c -o $@ $<

build/update.o: ALL_CFLAGS += -DSC_COMMIT='"$(SC_COMMIT)"'
build/update.o: build/commit

build/commit: FORCE | build
	@echo '$(SC_COMMIT)' | cmp -s - $@ || echo '$(SC_COMMIT)' >$@

build/sqlite3.o: third_party/sqlite/sqlite3.c | build
	$(CC) $(CFLAGS) -DSQLITE_OMIT_LOAD_EXTENSION -DSQLITE_DQS=0 -c -o $@ $<

build/miniz.o: third_party/miniz/miniz.c | build
	$(CC) $(CFLAGS) -c -o $@ $<

build:
	mkdir -p build

test: scannito
	sh tests/run.sh ./scannito

clean:
	rm -rf build scannito

.PHONY: test clean FORCE
