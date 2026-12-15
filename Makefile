# Build signet-lang and the separate kit tests with TinyCC. See README.md.
TCC ?= tcc
CC ?= cc
CFLAGS = -std=c99 -Wall -Werror -Isrc
CLANG_FLAGS = -std=c99 -Wall -Wextra -Wswitch-enum -Werror -fsyntax-only -Isrc
HASH = src/base/field.c src/base/hash.c
RELATIONS = src/protocol/relations.c src/protocol/request.c src/protocol/share.c \
	src/protocol/combine.c src/protocol/present.c src/protocol/ledger.c \
	src/protocol/ledger_bytes.c src/protocol/transition.c src/protocol/wire.c \
	src/protocol/proposal.c src/protocol/use.c src/protocol/holder.c src/protocol/answer.c
PROTOCOL = src/kernel/protocol.c src/kernel/steps.c $(RELATIONS)
BASE = src/kernel/base.c src/kernel/block.c src/kernel/hash.c src/kernel/merkle.c \
       src/base/merkle.c $(HASH)
KERNEL = src/kernel/kernel.c src/kernel/interval.c src/kernel/face.c \
         src/kernel/grid.c src/kernel/path.c src/kernel/fill.c src/kernel/equiv.c \
         src/kernel/glue.c src/kernel/quotient.c src/kernel/finite.c \
         src/kernel/cocell.c src/kernel/table.c src/kernel/cell.c src/kernel/history.c \
         src/kernel/command.c src/kernel/word.c src/safety/reply.c \
         $(BASE) $(PROTOCOL)
CORE = src/front/base.c src/front/lexer.c src/front/parser.c src/front/front.c src/front/eval.c src/front/check.c src/front/lower.c $(KERNEL)
SAFETY = src/safety/check.c src/safety/proof.c src/safety/request.c
FRONT = $(CORE) $(SAFETY)
S4_FRONT = $(filter-out $(PROTOCOL),$(FRONT))
LEGACY_FRONT = $(filter-out $(BASE),$(S4_FRONT))
TARGET = src/wasm.c src/safety/target.c
SRC = src/main.c $(FRONT) $(TARGET)
FRONT_TOOL = test/fronttool.c $(filter-out src/front/front.c,$(FRONT))
KIT = src/main.c $(CORE) src/wasm.c test/kit.c
HEADERS = $(wildcard src/*.h src/front/*.h src/kernel/*.h src/safety/*.h src/base/*.h src/protocol/*.h)

.PHONY: build check check-clang clean laws kit-tests evidence replay cli dashes force

build: build/langc build/fronttool

EDITOR = $(wildcard src/editor/*.c)
EDITOR_HEADERS = $(wildcard src/editor/*.h)

.PHONY: identity
identity: build/identity
	build/identity

.PHONY: base-identity
base-identity: build/base-identity
	build/base-identity

.PHONY: protocol-identity
protocol-identity: build/protocol-identity
	build/protocol-identity

build/protocol-identity: test/s3/identity.c $(FRONT) $(HEADERS) $(EDITOR) $(EDITOR_HEADERS) build/domain.c
	$(TCC) $(CFLAGS) -DSIGNET_EDITOR -DSIGNET_PROFILE_3 -o $@ test/s3/identity.c $(EDITOR) $(FRONT) build/domain.c

build/base-identity: test/s3/identity.c $(S4_FRONT) $(HEADERS) $(EDITOR) $(EDITOR_HEADERS) build/domain.c
	$(TCC) $(CFLAGS) -DSIGNET_EDITOR -DSIGNET_PROFILE_2 -o $@ test/s3/identity.c $(EDITOR) $(S4_FRONT) build/domain.c

build/identity: test/s3/identity.c $(LEGACY_FRONT) $(HEADERS) $(EDITOR) $(EDITOR_HEADERS) build/domain.c
	$(TCC) $(CFLAGS) -DSIGNET_EDITOR -o $@ test/s3/identity.c $(EDITOR) $(LEGACY_FRONT) build/domain.c

# The local editor has a separate main and a pinned amalgamation.
SQLITE_DIR ?=
SQLITE_FLAGS = -DSQLITE_THREADSAFE=0 -DSQLITE_OMIT_LOAD_EXTENSION -DSQLITE_DQS=0 \
               -DSQLITE_DEFAULT_MEMSTATUS=0 -DSQLITE_DISABLE_INTRINSIC
DB = $(wildcard src/db/*.c)
DB_HEADERS = $(wildcard src/db/*.h)
DB_SRC = $(EDITOR) $(DB) $(LEGACY_FRONT) build/domain.c
S4_DB_SRC = $(DB_SRC) $(BASE)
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

S4_FLAGS = $(DB_FLAGS) -DSIGNET_PROFILE_2
.PHONY: editor-s4 base-cli
editor-s4: build/signet-db-s4

build/signet-db-s4: src/editor_main.c $(DB_DEPS) $(BASE)
	$(TCC) $(CFLAGS) $(S4_FLAGS) -o $@ src/editor_main.c $(S4_DB_SRC) build/sqlite3.o

base-cli: build/editor-cli build/signet-db build/signet-db-s4
	build/editor-cli --s4

S5_DB_SRC = $(S4_DB_SRC) $(PROTOCOL)
S5_FLAGS = $(DB_FLAGS) -DSIGNET_PROFILE_3
.PHONY: protocol-cli editor-s5 protocol-storage check-protocol-editor
editor-s5: build/signet-db-s5

build/signet-db-s5: src/editor_main.c $(DB_DEPS) $(BASE) $(PROTOCOL)
	$(TCC) $(CFLAGS) $(S5_FLAGS) -o $@ src/editor_main.c $(S5_DB_SRC) build/sqlite3.o

protocol-cli: build/editor-cli build/signet-db build/signet-db-s4 build/signet-db-s5
	build/editor-cli --s5

protocol-storage: build/protocol-storage
	build/protocol-storage

build/protocol-storage: test/s4/editor.c test/s4/reference.c test/s4/reference.h test/s5/store_cases.h $(DB_DEPS) $(BASE) $(PROTOCOL)
	$(TCC) $(CFLAGS) $(S5_FLAGS) -o $@ test/s4/editor.c test/s4/reference.c $(S5_DB_SRC) build/sqlite3.o

check-protocol-editor: protocol-cli protocol-storage
	$(CC) $(CLANG_FLAGS) $(S5_FLAGS) $(S5_DB_SRC) src/editor_main.c test/s4/editor.c test/s3/identity.c

.PHONY: base-storage check-base-editor
check-base-editor: base-cli base-storage
	$(CC) $(CLANG_FLAGS) $(S4_FLAGS) $(S4_DB_SRC) src/editor_main.c test/s4/editor.c test/s3/identity.c

base-storage: build/base-storage
	build/base-storage

build/base-storage: test/s4/editor.c test/s4/reference.c test/s4/reference.h $(DB_DEPS) $(BASE)
	$(TCC) $(CFLAGS) $(S4_FLAGS) -o $@ test/s4/editor.c test/s4/reference.c $(S4_DB_SRC) build/sqlite3.o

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

.PHONY: check-base-cross
build/signet-db-s4-san: src/editor_main.c $(S4_DB_SRC) $(HEADERS) $(EDITOR_HEADERS) $(DB_HEADERS) build/sqlite3-san.o
	$(CC) $(CFLAGS) $(SAN_FLAGS) $(S4_FLAGS) -o $@ src/editor_main.c $(S4_DB_SRC) build/sqlite3-san.o

check-base-cross: build/editor-cli build/signet-db build/signet-db-s4 build/signet-db-s4-san
	build/editor-cli --s4-cross
	$(CC) $(CFLAGS) $(SAN_FLAGS) $(S4_FLAGS) -o build/base-storage-san test/s4/editor.c test/s4/reference.c $(S4_DB_SRC) build/sqlite3-san.o
	build/base-storage-san

.PHONY: check-protocol-cross
build/signet-db-s5-san: src/editor_main.c $(S5_DB_SRC) $(HEADERS) $(EDITOR_HEADERS) $(DB_HEADERS) build/sqlite3-san.o
	$(SAN) $(S5_FLAGS) -o $@ src/editor_main.c $(S5_DB_SRC) build/sqlite3-san.o

check-protocol-cross: build/editor-cli build/signet-db build/signet-db-s4 build/signet-db-s5 build/signet-db-s5-san
	build/editor-cli --s5-cross
	$(SAN) $(S5_FLAGS) -o build/protocol-storage-san test/s4/editor.c test/s4/reference.c $(S5_DB_SRC) build/sqlite3-san.o
	build/protocol-storage-san

check-editor-sanitize: check-editor-cross check-base-cross check-protocol-cross
	build/editor-cli --bin build/signet-db-san
	$(CC) $(CFLAGS) $(SAN_FLAGS) -DSIGNET_EDITOR -o build/identity-san test/s3/identity.c $(EDITOR) $(LEGACY_FRONT) build/domain.c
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

.PHONY: base-laws
base-laws: build/laws
	build/laws s4

.PHONY: protocol-laws
protocol-laws: build/laws
	build/laws s5

S5_LIB = $(RELATIONS) src/base/merkle.c $(HASH)
S5_TEST = $(S5_LIB) test/s4/reference.c
S5_CASES = policy issue share combine present state collect phases wire proposal use durable capacity
S5_RUNS = $(addprefix protocol-,$(S5_CASES))
S5_SAN = $(addprefix protocol-san-,$(S5_CASES))
.PHONY: $(S5_RUNS) protocol-bindings
$(S5_RUNS): protocol-%: build/s5-%
	$<

protocol-bindings: build/s5-bindings
	build/s5-bindings >build/s5-vectors.txt
	cmp test/s5/vectors.txt build/s5-vectors.txt

build/s5-%: test/s5/%.c $(S5_TEST) test/s4/reference.h $(wildcard test/s5/*.h) $(HEADERS)
	mkdir -p build
	$(TCC) $(CFLAGS) -o $@ $< $(S5_TEST)

.PHONY: base-blocks
base-blocks: build/blocks
	build/blocks

build/blocks: test/s4/blocks.c $(FRONT) $(HEADERS) build/domain.c
	$(TCC) $(CFLAGS) -o $@ test/s4/blocks.c $(FRONT) build/domain.c

.PHONY: protocol-admission
protocol-admission: build/s5-admit build/s5-cost
	build/s5-admit
	build/s5-cost

build/s5-cost: test/s5/cost.c $(FRONT) build/domain.c $(HEADERS)
	$(TCC) $(CFLAGS) -DSIGNET_WORK_TEST -o $@ $< $(FRONT) build/domain.c

build/s5-admit: test/s5/admit.c $(FRONT) $(TARGET) build/domain.c $(HEADERS) $(wildcard test/s5/*.h)
	$(TCC) $(CFLAGS) -o $@ $< $(FRONT) $(TARGET) build/domain.c

.PHONY: protocol-evidence protocol-replay
protocol-evidence: build/evidence
	build/evidence s5

build/s5-%.agree: test/s5/%.lang build/replay force
	build/replay $< build/s5-$*.wasm build/s5-$*.calls build/s5-$*.want
	wasm-validate build/s5-$*.wasm
	node test/run-wasm.mjs build/s5-$*.wasm - <build/s5-$*.calls >build/s5-$*.got
	cmp build/s5-$*.want build/s5-$*.got

protocol-replay: build/s5-key.agree build/s5-register.agree build/s5-issue.agree \
                 build/s5-threshold.agree build/s5-public.agree build/s5-full.agree

.PHONY: base-evidence base-replay
base-evidence: build/evidence
	build/evidence s4

build/s4-%.agree: test/s4/%.lang build/replay force
	build/replay $< build/s4-$*.wasm build/s4-$*.calls build/s4-$*.want
	wasm-validate build/s4-$*.wasm
	node test/run-wasm.mjs build/s4-$*.wasm - <build/s4-$*.calls >build/s4-$*.got
	cmp build/s4-$*.want build/s4-$*.got

base-replay: build/s4-field.agree build/s4-bytes.agree build/s4-hash.agree \
             build/s4-tree.agree build/s4-depth.agree build/s4-commit.agree build/s4-keys.agree

.PHONY: base-field
base-field: build/field
	build/field

.PHONY: check-s4 check-base-sanitize
check-s4: base-field base-vectors base-hash base-merkle base-blocks base-laws base-evidence base-replay base-compare base-identity

.PHONY: check-s5 check-protocol-sanitize $(S5_SAN)
check-s5: protocol-laws $(S5_RUNS) protocol-bindings protocol-admission protocol-evidence protocol-replay protocol-identity

# Use the same tests and input files for the independent instrumented build.
SAN = $(CC) $(CFLAGS) $(SAN_FLAGS)
$(S5_SAN): protocol-san-%: build/san-s5-%
	$<

build/san-s5-%: test/s5/%.c $(S5_TEST) test/s4/reference.h $(wildcard test/s5/*.h) $(HEADERS)
	mkdir -p build
	$(SAN) -o $@ $< $(S5_TEST)

check-protocol-sanitize: build/domain.c $(S5_SAN) build/san-s5-bindings $(if $(strip $(SQLITE_DIR)),check-protocol-cross)
	build/san-s5-bindings >build/san-s5-vectors.txt
	cmp test/s5/vectors.txt build/san-s5-vectors.txt
	$(SAN) -o build/protocol-admit-san test/s5/admit.c $(FRONT) $(TARGET) build/domain.c
	build/protocol-admit-san
	$(SAN) -DSIGNET_WORK_TEST -o build/protocol-cost-san test/s5/cost.c $(FRONT) build/domain.c
	build/protocol-cost-san
	$(SAN) -o build/protocol-laws-san test/s2/check.c $(FRONT) build/domain.c
	build/protocol-laws-san s5
	$(SAN) -o build/protocol-evidence-san test/s2/evidence.c $(FRONT) build/domain.c
	build/protocol-evidence-san s5
	$(SAN) -DSIGNET_EDITOR -DSIGNET_PROFILE_3 -o build/protocol-identity-san test/s3/identity.c $(EDITOR) $(FRONT) build/domain.c
	build/protocol-identity-san

check-base-sanitize: build/domain.c
	$(SAN) -o build/field-san test/s4/field.c src/base/field.c
	build/field-san
	$(SAN) -o build/hash-san test/s4/hash.c test/s4/reference.c $(HASH) src/base/merkle.c
	build/hash-san
	$(SAN) -o build/merkle-san test/s4/merkle.c test/s4/reference.c $(HASH) src/base/merkle.c
	build/merkle-san
	$(SAN) -DSIGNET_COMPARISON -o build/base-compare-san test/s4/compare.c $(TRIAL) src/base/merkle.c
	build/base-compare-san
	$(SAN) -o build/blocks-san test/s4/blocks.c $(FRONT) build/domain.c
	build/blocks-san
	$(SAN) -o build/laws-san test/s2/check.c $(FRONT) build/domain.c
	build/laws-san s4
	$(SAN) -o build/evidence-san test/s2/evidence.c $(FRONT) build/domain.c
	build/evidence-san s4
	$(SAN) -DSIGNET_EDITOR -DSIGNET_PROFILE_2 -o build/base-identity-san test/s3/identity.c $(EDITOR) $(S4_FRONT) build/domain.c
	build/base-identity-san

.PHONY: base-vectors
base-vectors: build/vectors
	build/vectors >build/vectors.txt
	cmp test/s4/vectors.txt build/vectors.txt
	cmp src/base/rounds.h build/rounds.h

build/vectors: test/s4/vectors.c test/s4/reference.c test/s4/reference.h
	mkdir -p build
	$(TCC) $(CFLAGS) -o $@ test/s4/vectors.c test/s4/reference.c

.PHONY: base-hash
base-hash: build/hash
	build/hash

build/hash: test/s4/hash.c test/s4/reference.c test/s4/reference.h $(HASH) src/base/merkle.c $(HEADERS)
	mkdir -p build
	$(TCC) $(CFLAGS) -o $@ test/s4/hash.c test/s4/reference.c $(HASH) src/base/merkle.c

.PHONY: base-merkle
base-merkle: build/merkle
	build/merkle

TRIAL = test/s4/trial.c test/s4/reference.c src/editor/digest.c $(HASH)
.PHONY: base-compare
base-compare: build/base-compare
	build/base-compare

.PHONY: base-evm
base-evm: build/base-evm
	build/base-evm

build/base-evm: test/s4/evm.c test/s4/runtime.c $(TRIAL) src/base/merkle.c test/s4/compare.h test/s4/reference.h $(HEADERS) src/editor/digest.h
	mkdir -p build
	$(TCC) $(CFLAGS) -DSIGNET_COMPARISON -o $@ test/s4/evm.c test/s4/runtime.c $(TRIAL) src/base/merkle.c

build/base-compare: test/s4/compare.c $(TRIAL) test/s4/compare.h test/s4/reference.h $(HEADERS) src/base/merkle.c src/editor/digest.h
	mkdir -p build
	$(TCC) $(CFLAGS) -DSIGNET_COMPARISON -o $@ test/s4/compare.c $(TRIAL) src/base/merkle.c

build/merkle: test/s4/merkle.c test/s4/reference.c test/s4/reference.h $(HASH) $(HEADERS) src/base/merkle.c
	mkdir -p build
	$(TCC) $(CFLAGS) -o $@ test/s4/merkle.c test/s4/reference.c $(HASH) src/base/merkle.c

build/field: test/s4/field.c src/base/field.c $(HEADERS)
	mkdir -p build
	$(TCC) $(CFLAGS) -o $@ test/s4/field.c src/base/field.c

build/evidence: test/s2/evidence.c $(FRONT) $(HEADERS) build/domain.c
	$(TCC) $(CFLAGS) -o $@ test/s2/evidence.c $(FRONT) build/domain.c

build/bytes: test/s2/bytes.c src/safety/reply.c src/safety/reply.h
	mkdir -p build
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
	$(CC) $(CLANG_FLAGS) $(wildcard test/s5/*.c)
	$(CC) $(CLANG_FLAGS) $(filter-out test/s4/editor.c,$(wildcard test/s4/*.c))
	$(CC) $(CLANG_FLAGS) test/s2/check.c test/s2/interval.c test/s2/history.c test/s2/evidence.c test/s2/bytes.c test/s2/replay.c test/kit.c test/s3/cli.c
	$(CC) $(CLANG_FLAGS) $(SRC) build/domain.c
	$(CC) $(CLANG_FLAGS) $(FRONT_TOOL)
	$(CC) $(CLANG_FLAGS) -DSIGNET_COMPARISON src/base/hash.c
	$(CC) $(CLANG_FLAGS) -DSIGNET_WORK_TEST src/base/hash.c src/kernel/kernel.c
	$(CC) $(CLANG_FLAGS) -DSIGNET_EDITOR test/s3/identity.c $(EDITOR) $(LEGACY_FRONT) build/domain.c
	$(CC) $(CLANG_FLAGS) -DSIGNET_EDITOR -DSIGNET_PROFILE_2 test/s3/identity.c $(EDITOR) $(S4_FRONT) build/domain.c
	$(CC) $(CLANG_FLAGS) -DSIGNET_EDITOR -DSIGNET_PROFILE_3 test/s3/identity.c $(EDITOR) $(FRONT) build/domain.c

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

check: build/langc build/fronttool check-clang laws evidence replay cli dashes check-s4 check-s5 \
       build/kit/build/langc build/kit/test build/kit/examples \
       $(if $(strip $(SQLITE_DIR)),check-s3 check-base-editor check-protocol-editor,identity)
	$(MAKE) -C build/kit -f ../../Makefile kit-tests
	build/fronttool

clean:
	rm -rf build
