# Build signet-lang and the separate kit tests with TinyCC. See README.md.
TCC ?= tcc
CC ?= cc
CFLAGS = -std=c99 -Wall -Werror -Isrc
CLANG_FLAGS = -std=c99 -Wall -Wextra -Wswitch-enum -Werror -fsyntax-only -Isrc
KERNEL = src/kernel/kernel.c src/kernel/interval.c src/kernel/face.c \
         src/kernel/grid.c src/kernel/path.c src/kernel/fill.c src/kernel/equiv.c \
         src/kernel/glue.c src/kernel/quotient.c src/kernel/finite.c \
         src/kernel/cocell.c src/kernel/table.c src/kernel/cell.c src/kernel/history.c \
         src/kernel/command.c src/kernel/word.c src/safety/reply.c
CORE = src/front/base.c src/front/lexer.c src/front/parser.c src/front/front.c src/front/eval.c src/front/check.c src/front/lower.c $(KERNEL)
SAFETY = src/safety/check.c src/safety/proof.c src/safety/request.c
FRONT = $(CORE) $(SAFETY)
TARGET = src/wasm.c src/safety/target.c
SRC = src/main.c $(FRONT) $(TARGET)
FRONT_TOOL = test/fronttool.c $(filter-out src/front/front.c,$(FRONT))
KIT = src/main.c $(CORE) src/wasm.c test/kit.c
HEADERS = $(wildcard src/*.h src/front/*.h src/kernel/*.h src/safety/*.h)

.PHONY: build check check-clang clean laws kit-tests evidence replay cli dashes force

build: build/langc build/fronttool

EDITOR = $(wildcard src/editor/*.c)
EDITOR_HEADERS = $(wildcard src/editor/*.h)

.PHONY: identity
identity: build/identity
	build/identity

build/identity: test/s3/identity.c $(FRONT) $(HEADERS) $(EDITOR) $(EDITOR_HEADERS) build/domain.c
	$(TCC) $(CFLAGS) -DSIGNET_EDITOR -o $@ test/s3/identity.c $(EDITOR) $(FRONT) build/domain.c

# The local editor has a separate main and a pinned amalgamation.
SQLITE_DIR ?=
SQLITE_FLAGS = -DSQLITE_THREADSAFE=0 -DSQLITE_OMIT_LOAD_EXTENSION -DSQLITE_DQS=0 \
               -DSQLITE_DEFAULT_MEMSTATUS=0 -DSQLITE_DISABLE_INTRINSIC
DB = $(wildcard src/db/*.c)
DB_HEADERS = $(wildcard src/db/*.h)
DB_SRC = $(EDITOR) $(DB) $(FRONT) build/domain.c
DB_DEPS = $(DB_SRC) $(HEADERS) $(EDITOR_HEADERS) $(DB_HEADERS) build/sqlite3.o
DB_FLAGS = -DSIGNET_EDITOR -I"$(SQLITE_DIR)"

.PHONY: sqlite-inputs storage
sqlite-inputs:
	$(if $(strip $(SQLITE_DIR)),,$(error set SQLITE_DIR to the pinned SQLite directory))
	mkdir -p build
	shasum -a 256 "$(SQLITE_DIR)/sqlite3.c" "$(SQLITE_DIR)/sqlite3.h" domain/domain.lang >build/inputs.txt
	cut -c 1-64 build/inputs.txt >build/inputs.sha256
	cmp test/s3/inputs.sha256 build/inputs.sha256

build/sqlite3.o: sqlite-inputs
	$(TCC) $(SQLITE_FLAGS) -c "$(SQLITE_DIR)/sqlite3.c" -o $@

build/storage: test/s3/storage.c $(DB_DEPS)
	$(TCC) $(CFLAGS) $(DB_FLAGS) -DSIGNET_DB_TEST -o $@ test/s3/storage.c $(DB_SRC) build/sqlite3.o

storage: build/storage
	build/storage

build/editor-cli: test/s3/cli.c
	mkdir -p build
	$(TCC) $(CFLAGS) -o $@ test/s3/cli.c

.PHONY: editor-cli editor check-s3 check-editor-clang
editor: build/signet-db

build/signet-db: src/editor_main.c $(DB_DEPS)
	$(TCC) $(CFLAGS) $(DB_FLAGS) -o $@ src/editor_main.c $(DB_SRC) build/sqlite3.o

editor-cli: build/editor-cli build/signet-db
	build/editor-cli

check-editor-clang: sqlite-inputs build/domain.c
	$(CC) $(CLANG_FLAGS) $(DB_FLAGS) -DSIGNET_DB_TEST $(DB_SRC) test/s3/storage.c
	$(CC) $(CLANG_FLAGS) $(DB_FLAGS) $(DB_SRC) src/editor_main.c test/s3/identity.c test/s3/cli.c

check-s3: identity check-editor-clang storage editor-cli

# The host linker cannot read the TinyCC relocatable object. Use
# the same pinned input and options in a separate Clang test build.
SAN_FLAGS = -g -O1 -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize-recover=all
.PHONY: check-editor-sanitize check-editor-cross
build/sqlite3-san.o: sqlite-inputs
	$(CC) -std=c99 -O1 -g -fsanitize=address $(SQLITE_FLAGS) -c "$(SQLITE_DIR)/sqlite3.c" -o $@

build/signet-db-san: src/editor_main.c $(DB_SRC) $(HEADERS) $(EDITOR_HEADERS) $(DB_HEADERS) build/sqlite3-san.o
	$(CC) $(CFLAGS) $(SAN_FLAGS) $(DB_FLAGS) -o $@ src/editor_main.c $(DB_SRC) build/sqlite3-san.o

check-editor-cross: build/editor-cli build/signet-db build/signet-db-san
	build/editor-cli --cross

check-editor-sanitize: check-editor-cross
	build/editor-cli --bin build/signet-db-san
	$(CC) $(CFLAGS) $(SAN_FLAGS) -DSIGNET_EDITOR -o build/identity-san test/s3/identity.c $(EDITOR) $(FRONT) build/domain.c
	build/identity-san
	$(CC) $(CFLAGS) $(SAN_FLAGS) $(DB_FLAGS) -DSIGNET_DB_TEST -o build/storage-san test/s3/storage.c $(DB_SRC) build/sqlite3-san.o
	build/storage-san

build/domain.c: domain/domain.lang gen/embed.c
	mkdir -p build
	$(TCC) -run gen/embed.c domain/domain.lang build/domain.c

build/langc: $(SRC) $(HEADERS) build/domain.c
	$(TCC) $(CFLAGS) -o build/langc $(SRC) build/domain.c

build/fronttool: $(FRONT_TOOL) $(HEADERS)
	mkdir -p build
	$(TCC) $(CFLAGS) -o build/fronttool $(FRONT_TOOL)

build/laws: test/s2/check.c $(FRONT) $(HEADERS) build/domain.c
	$(TCC) $(CFLAGS) -o $@ test/s2/check.c $(FRONT) build/domain.c

build/interval: test/s2/interval.c $(FRONT) $(HEADERS) build/domain.c
	$(TCC) $(CFLAGS) -o $@ test/s2/interval.c $(FRONT) build/domain.c

build/history: test/s2/history.c $(FRONT) $(HEADERS) build/domain.c
	$(TCC) $(CFLAGS) -o $@ test/s2/history.c $(FRONT) build/domain.c

laws: build/laws build/interval build/history
	build/laws
	build/interval
	build/history

build/evidence: test/s2/evidence.c $(FRONT) $(HEADERS) build/domain.c
	$(TCC) $(CFLAGS) -o $@ test/s2/evidence.c $(FRONT) build/domain.c

build/bytes: test/s2/bytes.c src/safety/reply.c src/safety/reply.h
	$(TCC) $(CFLAGS) -o $@ test/s2/bytes.c src/safety/reply.c

evidence: build/evidence build/bytes
	build/evidence
	build/bytes

build/replay: test/s2/replay.c $(FRONT) $(TARGET) $(HEADERS) build/domain.c
	$(TCC) $(CFLAGS) -o $@ test/s2/replay.c $(FRONT) $(TARGET) build/domain.c

build/%.agree: test/s2/%.lang build/replay force
	build/replay $< build/$*.wasm build/$*.calls build/$*.want
	wasm-validate build/$*.wasm
	node test/run-wasm.mjs build/$*.wasm - <build/$*.calls >build/$*.got
	cmp build/$*.want build/$*.got

replay: build/word.agree build/bounded.agree build/proof.agree build/reply.agree \
        build/algebra.agree build/divisor.agree build/scalar-path.agree build/limits.agree \
        build/aliases.agree build/path.agree build/fill.agree build/ua.agree \
        build/quot.agree build/fold.agree build/box.agree

check-clang: build/domain.c
	$(CC) $(CLANG_FLAGS) test/s2/check.c test/s2/interval.c test/s2/history.c test/s2/evidence.c test/s2/bytes.c test/s2/replay.c test/kit.c
	$(CC) $(CLANG_FLAGS) $(SRC) build/domain.c
	$(CC) $(CLANG_FLAGS) $(FRONT_TOOL)

build/kit/build/langc: $(KIT) $(HEADERS) build/domain.c
	mkdir -p build/kit/build
	$(TCC) $(CFLAGS) -o $@ $(KIT) build/domain.c

build/kit/test build/kit/examples:
	mkdir -p build/kit
	$(if $(wildcard $@),,ln -s ../../$(notdir $@) $@)

kit-tests:
	$(if $(filter $(realpath ../../test),$(realpath test)),,$(error run make check in the project root))
	$(if $(filter $(realpath ../../examples),$(realpath examples)),,$(error expected the original kit examples))
	sh test/gate.sh
	sh test/review.sh

cli: build/langc
	out=$$(build/langc check test/s2/ua.lang) && test "$$out" = "ok"
	out=$$(build/langc eval test/s2/word.lang answer) && test "$$out" = "42"
	out=$$(build/langc request test/s2/word.lang answer 010801002a00000000000000) && test "$$out" = "Ok 42 0 0"
	out=$$(build/langc request test/s2/word.lang answer 010801002b00000000000000) && test "$$out" = "BadProof 0 0 0"
	out=$$(build/langc request test/s2/bytes.lang start 01040300000000000000000006000000000000000100000000000000) && test "$$out" = "ZeroDivisor 43 7 2"
	build/langc ir test/s2/word.lang >build/cli-word.ir
	rg -q '^  range 42\.\.42' build/cli-word.ir
	build/langc abi test/s2/word.lang >build/cli-word.abi
	printf '.status\nanswer\nanswer.check\nfull\nfull.check\nkeep\nkeep.check\nneutral\nneutral.check\ncopy\ncopy.check\nsmaller\nsmaller.check\nsame\nsame.check\nalways\nalways.check\nsample\nsample.check\nchoose\nchoose.check\nbounded\nbounded.check\n' >build/cli-word.abi.want
	cmp build/cli-word.abi.want build/cli-word.abi
	out=$$(build/langc abi test/s2/finite.lang) && test -z "$$out"
	build/langc build test/s2/word.lang -o build/cli-word.wasm
	wasm-validate build/cli-word.wasm
	out=$$(node test/run-wasm.mjs build/cli-word.wasm answer) && test "$$out" = "42"
	out=$$(node test/run-wasm.mjs build/cli-word.wasm .status) && test "$$out" = "0"
	out=$$(node test/run-wasm.mjs build/cli-word.wasm answer.check 42) && test "$$out" = "0"
	out=$$(node test/run-wasm.mjs build/cli-word.wasm answer.check 41) && test "$$out" = "8"
	status=0; err=$$(build/langc check examples/entries.lang 2>&1 >/dev/null) || status=$$?; test "$$status" -eq 1 && case "$$err" in 'langc: SAFETY_RANGE:'*) ;; *) false ;; esac
	status=0; err=$$(build/langc build test/s2/word.lang -o build/no-such-dir/out.wasm 2>&1 >/dev/null) || status=$$?; test "$$status" -eq 2 && case "$$err" in 'langc: IO:'*) ;; *) false ;; esac
	rm -f build/cli-empty.wasm
	status=0; err=$$(build/langc build test/s2/finite.lang -o build/cli-empty.wasm 2>&1 >/dev/null) || status=$$?; test "$$status" -eq 1 && test ! -e build/cli-empty.wasm && case "$$err" in 'langc: SAFETY_CODE:'*) ;; *) false ;; esac
	printf 'def %s : Nat := 1\n' "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" >build/cli-long.lang
	status=0; err=$$(build/langc abi build/cli-long.lang 2>&1 >/dev/null) || status=$$?; test "$$status" -eq 1 && case "$$err" in 'langc: SAFETY_CODE:'*) ;; *) false ;; esac
	status=0; err=$$(build/langc build build/cli-long.lang -o build/cli-long.wasm 2>&1 >/dev/null) || status=$$?; test "$$status" -eq 1 && case "$$err" in 'langc: SAFETY_CODE:'*) ;; *) false ;; esac

dashes:
	@status=0; rg -n -g '!design/DESIGN.md' -g '!build/**' '\x{2013}|\x{2014}' . || status=$$?; test "$$status" -eq 1

check: build/langc build/fronttool check-clang laws evidence replay cli dashes build/kit/build/langc build/kit/test build/kit/examples $(if $(strip $(SQLITE_DIR)),check-s3,identity)
	$(MAKE) -C build/kit -f ../../Makefile kit-tests
	build/fronttool

clean:
	rm -rf build
