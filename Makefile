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
S5_LIB = $(RELATIONS) src/base/merkle.c $(HASH)
PROTOCOL = src/kernel/protocol.c src/kernel/steps.c $(RELATIONS)
T1_META = src/kernel/manifest.c src/t1/manifest.c
BASE = src/kernel/base.c src/kernel/block.c src/kernel/hash.c src/kernel/merkle.c \
       src/base/merkle.c $(HASH)
KERNEL = src/kernel/kernel.c src/kernel/interval.c src/kernel/face.c \
         src/kernel/grid.c src/kernel/path.c src/kernel/fill.c src/kernel/equiv.c \
         src/kernel/glue.c src/kernel/quotient.c src/kernel/finite.c \
         src/kernel/cocell.c src/kernel/table.c src/kernel/cell.c src/kernel/history.c \
         src/kernel/command.c src/kernel/word.c src/safety/reply.c \
         $(BASE) $(PROTOCOL) $(T1_META)
CORE = src/front/base.c src/front/lexer.c src/front/parser.c src/front/front.c src/front/eval.c src/front/check.c src/front/lower.c $(KERNEL)
SAFETY = src/safety/check.c src/safety/proof.c src/safety/request.c
FRONT = $(CORE) $(SAFETY)
S5_FRONT = $(filter-out $(T1_META),$(FRONT))
S4_FRONT = $(filter-out $(PROTOCOL),$(S5_FRONT))
LEGACY_FRONT = $(filter-out $(BASE),$(S4_FRONT))
T1_TARGET = src/t1/wasm_asm.c src/t1/wasm_base.c src/t1/wasm_proto.c src/t1/wasm_state.c src/t1/wasm_t1.c src/t1/mjs.c
T2_STARK = src/t2/evm_stark.c src/t2/evm_stark_air.c
T2_CORE = src/t2/evm_asm.c src/t2/t2_core.c src/t2/evm_base.c src/t2/evm_contract.c src/t2/evm_contract_s9.c $(T2_STARK)
T2_TARGET = $(T2_CORE) src/proof/s9_channel.c src/t2/t2_manifest.c src/t2/t2_bundle.c
TARGET = src/wasm.c src/safety/target.c $(T1_TARGET) $(T2_TARGET)
TOOLS = src/front/format.c src/front/json.c src/front/hints.c
MCP = src/mcp/json.c src/mcp/server.c
SRC = src/main.c $(TOOLS) $(MCP) $(FRONT) $(TARGET)
FRONT_TOOL = test/fronttool.c $(filter-out src/front/front.c,$(FRONT))
KIT = src/main.c $(CORE) src/wasm.c test/kit.c
HEADERS = $(wildcard src/*.h src/front/*.h src/kernel/*.h src/safety/*.h src/base/*.h src/protocol/*.h src/t1/*.h src/t2/*.h)
HEADERS += $(wildcard src/mcp/*.h)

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

.PHONY: protocol-identity t1-identity
protocol-identity: build/protocol-identity
	build/protocol-identity

t1-identity: build/t1-identity
	build/t1-identity

build/t1-identity: test/s3/identity.c $(FRONT) $(HEADERS) $(EDITOR) $(EDITOR_HEADERS) build/domain.c
	$(TCC) $(CFLAGS) -DSIGNET_EDITOR -DSIGNET_PROFILE_4 -o $@ test/s3/identity.c $(EDITOR) $(FRONT) build/domain.c

build/protocol-identity: test/s3/identity.c $(S5_FRONT) $(HEADERS) $(EDITOR) $(EDITOR_HEADERS) build/domain.c
	$(TCC) $(CFLAGS) -DSIGNET_EDITOR -DSIGNET_PROFILE_3 -o $@ test/s3/identity.c $(EDITOR) $(S5_FRONT) build/domain.c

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

S6_DB_SRC = $(S5_DB_SRC) $(T1_META)
S6_FLAGS = $(DB_FLAGS) -DSIGNET_PROFILE_4
.PHONY: t1-cli editor-s6 t1-storage check-t1-editor
editor-s6: build/signet-db-s6

build/signet-db-s6: src/editor_main.c $(DB_DEPS) $(BASE) $(PROTOCOL) $(T1_META)
	$(TCC) $(CFLAGS) $(S6_FLAGS) -o $@ src/editor_main.c $(S6_DB_SRC) build/sqlite3.o

t1-cli: build/editor-cli build/signet-db build/signet-db-s4 build/signet-db-s5 build/signet-db-s6
	build/editor-cli --s6

t1-storage: build/t1-storage
	build/t1-storage

build/t1-storage: test/s4/editor.c test/s4/reference.c test/s4/reference.h test/s5/store_cases.h test/s6/store_cases.h $(DB_DEPS) $(BASE) $(PROTOCOL) $(T1_META)
	$(TCC) $(CFLAGS) $(S6_FLAGS) -o $@ test/s4/editor.c test/s4/reference.c $(S6_DB_SRC) build/sqlite3.o

check-t1-editor: t1-cli t1-storage
	$(CC) $(CLANG_FLAGS) $(S6_FLAGS) $(S6_DB_SRC) src/editor_main.c test/s4/editor.c test/s3/identity.c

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

.PHONY: check-t1-cross check-t1-sanitize
build/signet-db-s6-san: src/editor_main.c $(S6_DB_SRC) $(HEADERS) $(EDITOR_HEADERS) $(DB_HEADERS) build/sqlite3-san.o
	$(SAN) $(S6_FLAGS) -o $@ src/editor_main.c $(S6_DB_SRC) build/sqlite3-san.o

check-t1-cross: build/editor-cli build/signet-db build/signet-db-s4 build/signet-db-s5 build/signet-db-s6 build/signet-db-s6-san
	build/editor-cli --s6-cross
	$(SAN) $(S6_FLAGS) -o build/t1-storage-san test/s4/editor.c test/s4/reference.c $(S6_DB_SRC) build/sqlite3-san.o
	build/t1-storage-san

check-editor-sanitize: check-editor-cross check-base-cross check-protocol-cross check-t1-cross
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

.PHONY: protocol-laws t1-laws t1-scalar t1-protocol t2-laws t2-audit t2-evm s9-laws
protocol-laws: build/laws
	build/laws s5

t1-laws: build/laws
	build/laws s6

t2-laws: build/laws
	build/laws s7

s9-laws: build/laws
	build/laws s9

build/s7-t2-audit: test/s7/t2_audit.c $(T2_CORE) src/proof/s9_channel.c $(S5_LIB) src/t1/manifest.c $(HEADERS)
	mkdir -p build
	$(TCC) $(CFLAGS) -o $@ test/s7/t2_audit.c $(T2_CORE) src/proof/s9_channel.c $(S5_LIB) src/t1/manifest.c

t2-audit: build/s7-t2-audit
	build/s7-t2-audit

build/s7-t2-evm: test/s7/t2_evm.c test/s6/runner.h $(T2_CORE) src/proof/s9_channel.c $(S5_LIB) src/t1/manifest.c $(HEADERS)
	mkdir -p build
	$(TCC) $(CFLAGS) -o $@ test/s7/t2_evm.c $(T2_CORE) src/proof/s9_channel.c $(S5_LIB) src/t1/manifest.c

t2-evm: build/langc build/t1-verify build/s7-t2-evm $(if $(strip $(SQLITE_DIR)),build/signet-db-s6,)
	build/s7-t2-evm

build/s6-t1-scalar: test/s6/t1_scalar.c test/s6/runner.h $(S5_LIB) src/t1/manifest.c src/t1/wasm_asm.c $(HEADERS)
	mkdir -p build
	$(TCC) $(CFLAGS) -o $@ test/s6/t1_scalar.c $(S5_LIB) src/t1/manifest.c src/t1/wasm_asm.c

t1-scalar: build/langc build/s6-t1-scalar
	build/s6-t1-scalar

S9_VERIFY = src/proof/s9_channel.c src/proof/s9_air.c src/proof/s9_verify.c
S8_VERIFY = src/proof/air.c src/proof/channel.c src/proof/verify.c src/proof/batch.c src/proof/execution.c $(S9_VERIFY)
S8_SRC = $(S8_VERIFY) src/proof/prover.c
S9_SRC = $(S8_SRC) src/proof/s9_prover.c
S8_HEADERS = $(wildcard src/proof/*.h)
S8_TEST = -DSIGNET_WORK_TEST $(S8_SRC) $(S5_LIB) src/t1/manifest.c
S9_TEST = -DSIGNET_WORK_TEST $(S9_SRC) $(S5_LIB) src/t1/manifest.c

build/t1-verify: test/s6/t1_verify.c $(S5_LIB) src/t1/manifest.c $(HEADERS) $(S8_VERIFY) $(S8_HEADERS)
	mkdir -p build
	$(TCC) $(CFLAGS) -o $@ test/s6/t1_verify.c $(S5_LIB) src/t1/manifest.c $(S8_VERIFY)

build/s9-prereq: test/s9/s9_prereq.c $(S9_SRC) $(S5_LIB) src/t1/manifest.c $(HEADERS) $(S8_HEADERS)
	mkdir -p build
	$(TCC) $(CFLAGS) -o $@ test/s9/s9_prereq.c $(S9_TEST)

build/s9-stark: test/s9/s9_stark.c $(S9_SRC) $(S5_LIB) src/t1/manifest.c $(HEADERS) $(S8_HEADERS)
	mkdir -p build
	$(TCC) $(CFLAGS) -o $@ test/s9/s9_stark.c $(S9_TEST)

build/s9-evm-unit: test/s9/s9_evm_unit.c test/s6/runner.h $(T2_CORE) $(S9_SRC) $(S5_LIB) src/t1/manifest.c $(HEADERS) $(S8_HEADERS)
	mkdir -p build
	$(TCC) $(CFLAGS) -o $@ test/s9/s9_evm_unit.c $(T2_CORE) $(S9_TEST)

build/s9-t2-evm: test/s9/s9_t2_evm.c test/s6/runner.h $(T2_CORE) $(S9_SRC) $(S5_LIB) src/t1/manifest.c $(HEADERS) $(S8_HEADERS)
	mkdir -p build
	$(TCC) $(CFLAGS) -o $@ test/s9/s9_t2_evm.c $(T2_CORE) $(S9_TEST)

.PHONY: s9-prereq s9-stark s9-b-san s9-evm-unit s9-evm-unit-san s9-t2-evm s9-t2-evm-san check-s9 check-s9-sanitize
s9-prereq: build/s9-prereq
	build/s9-prereq

s9-stark: build/s9-stark
	build/s9-stark

s9-evm-unit: build/s9-evm-unit
	build/s9-evm-unit

s9-t2-evm: build/langc build/t1-verify build/s9-t2-evm $(if $(strip $(SQLITE_DIR)),build/signet-db-s6,)
	build/s9-t2-evm

check-s9: s9-laws s9-prereq s9-stark s9-evm-unit s9-t2-evm

s9-evm-unit-san:
	$(SAN) -Wextra -Wswitch-enum -o build/s9-evm-unit-san test/s9/s9_evm_unit.c $(T2_CORE) $(S9_TEST)
	build/s9-evm-unit-san

s9-t2-evm-san: build/domain.c $(if $(strip $(SQLITE_DIR)),build/signet-db-s6,)
	$(SAN) -Wextra -Wswitch-enum -o build/t1-verify-san test/s6/t1_verify.c $(S5_LIB) src/t1/manifest.c $(S8_VERIFY)
	$(SAN) -Wextra -Wswitch-enum -o build/langc-s9-san $(SRC) build/domain.c
	$(SAN) -Wextra -Wswitch-enum -o build/s9-t2-evm-san test/s9/s9_t2_evm.c $(T2_CORE) $(S9_TEST)
	SIGNET_LANGC=build/langc-s9-san SIGNET_T1_VERIFY=build/t1-verify-san build/s9-t2-evm-san

check-s9-sanitize: check-s9 build/domain.c $(if $(strip $(SQLITE_DIR)),build/signet-db-s6,)
	cp build/s9-issue.bin build/s9-issue-tcc.bin
	cp build/s9-share.bin build/s9-share-tcc.bin
	cp build/s9-present.bin build/s9-present-tcc.bin
	cp build/s9-propose.bin build/s9-propose-tcc.bin
	$(SAN) -Wextra -Wswitch-enum -o build/s9-laws-san test/s2/check.c $(FRONT) build/domain.c
	build/s9-laws-san s9
	$(SAN) -Wextra -Wswitch-enum -o build/s9-prereq-san test/s9/s9_prereq.c $(S9_TEST)
	build/s9-prereq-san
	$(SAN) -Wextra -Wswitch-enum -o build/s9-stark-san test/s9/s9_stark.c $(S9_TEST)
	build/s9-stark-san
	cmp build/s9-issue-tcc.bin build/s9-issue.bin
	cmp build/s9-share-tcc.bin build/s9-share.bin
	cmp build/s9-present-tcc.bin build/s9-present.bin
	cmp build/s9-propose-tcc.bin build/s9-propose.bin
	$(SAN) -Wextra -Wswitch-enum -o build/s9-evm-unit-san test/s9/s9_evm_unit.c $(T2_CORE) $(S9_TEST)
	build/s9-evm-unit-san
	$(SAN) -Wextra -Wswitch-enum -o build/t1-verify-san test/s6/t1_verify.c $(S5_LIB) src/t1/manifest.c $(S8_VERIFY)
	$(SAN) -Wextra -Wswitch-enum -o build/langc-s9-san $(SRC) build/domain.c
	build/langc build test/s9/s9_policy.lang --t2 --s9 --manifest t2S9Policy --policy-def pol3 -o build/s9-tcc-pol3.json
	build/langc-s9-san build test/s9/s9_policy.lang --t2 --s9 --manifest t2S9Policy --policy-def pol3 -o build/s9-san-pol3.json
	cmp build/s9-tcc-pol3.json build/s9-san-pol3.json
	build/langc build test/s9/s9_policy.lang --t2 --s9 --runtime --manifest t2S9Policy --policy-def pol3 -o build/s9-tcc-pol3.hex
	build/langc-s9-san build test/s9/s9_policy.lang --t2 --s9 --runtime --manifest t2S9Policy --policy-def pol3 -o build/s9-san-pol3.hex
	cmp build/s9-tcc-pol3.hex build/s9-san-pol3.hex
	$(SAN) -Wextra -Wswitch-enum -o build/s9-t2-evm-san test/s9/s9_t2_evm.c $(T2_CORE) $(S9_TEST)
	SIGNET_LANGC=build/langc-s9-san SIGNET_T1_VERIFY=build/t1-verify-san build/s9-t2-evm-san

s9-b-san: s9-prereq s9-stark
	cp build/s9-issue.bin build/s9-issue-tcc.bin
	cp build/s9-share.bin build/s9-share-tcc.bin
	cp build/s9-present.bin build/s9-present-tcc.bin
	cp build/s9-propose.bin build/s9-propose-tcc.bin
	$(SAN) -Wextra -Wswitch-enum -o build/s9-prereq-san test/s9/s9_prereq.c $(S9_TEST)
	build/s9-prereq-san
	$(SAN) -Wextra -Wswitch-enum -o build/s9-stark-san test/s9/s9_stark.c $(S9_TEST)
	build/s9-stark-san
	cmp build/s9-issue-tcc.bin build/s9-issue.bin
	cmp build/s9-share-tcc.bin build/s9-share.bin
	cmp build/s9-present-tcc.bin build/s9-present.bin
	cmp build/s9-propose-tcc.bin build/s9-propose.bin

.PHONY: check-s8 check-s8-sanitize
check-s8: build/t1-verify
	$(TCC) $(CFLAGS) src/base/field.c -run test/s8/math.c
	$(TCC) $(CFLAGS) $(S5_LIB) src/proof/air.c -run test/s8/air.c
	$(TCC) $(CFLAGS) -o build/proof test/s8/proof.c $(S8_TEST)
	build/proof
	build/t1-verify --s8-issue build/policy.bin build/request.bin 7 build/claim.bin build/issue.bin
	build/t1-verify --s8-share build/policy.bin build/request.bin build/partial.bin build/share.bin
	status=0; build/t1-verify --s8-issue build/policy.bin build/request.bin 5 build/claim.bin build/issue.bin 2>/dev/null || status=$$?; test "$$status" -eq 1
	status=0; build/t1-verify --s8-issue build/policy.bin build/request.bin 7 build/claim.bin build/share.bin 2>/dev/null || status=$$?; test "$$status" -eq 1
	status=0; build/t1-verify --s8-share build/policy.bin build/request.bin build/partial.bin build/issue.bin 2>/dev/null || status=$$?; test "$$status" -eq 1
	status=0; build/t1-verify --s8-share build/policy.bin build/request.bin 2>/dev/null || status=$$?; test "$$status" -eq 1
	$(TCC) $(CFLAGS) -o build/present test/s8/present.c $(S8_TEST)
	build/present
	$(TCC) $(CFLAGS) -o build/execution test/s8/execution.c $(S8_TEST)
	build/execution

check-s8-sanitize: check-s8
	cp build/issue.bin build/issue-tcc.bin
	cp build/share.bin build/share-tcc.bin
	$(SAN) -Wextra -Wswitch-enum -o build/proof-san test/s8/proof.c $(S8_TEST)
	build/proof-san
	cmp build/issue-tcc.bin build/issue.bin
	cmp build/share-tcc.bin build/share.bin
	$(SAN) -Wextra -Wswitch-enum -o build/t1-verify-san test/s6/t1_verify.c $(S5_LIB) src/t1/manifest.c $(S8_VERIFY)
	build/t1-verify-san --s8-issue build/policy.bin build/request.bin 7 build/claim.bin build/issue.bin
	build/t1-verify-san --s8-share build/policy.bin build/request.bin build/partial.bin build/share.bin
	status=0; build/t1-verify-san --s8-issue build/policy.bin build/request.bin 5 build/claim.bin build/issue.bin 2>/dev/null || status=$$?; test "$$status" -eq 1
	status=0; build/t1-verify-san --s8-share build/policy.bin build/request.bin build/partial.bin build/issue.bin 2>/dev/null || status=$$?; test "$$status" -eq 1
	$(SAN) -Wextra -Wswitch-enum -o build/math-san test/s8/math.c src/base/field.c
	build/math-san
	$(SAN) -Wextra -Wswitch-enum -o build/air-san test/s8/air.c $(S5_LIB) src/proof/air.c
	build/air-san
	$(SAN) -Wextra -Wswitch-enum -o build/present-san test/s8/present.c $(S8_TEST)
	build/present-san
	$(SAN) -Wextra -Wswitch-enum -o build/execution-san test/s8/execution.c $(S8_TEST)
	build/execution-san

build/s6-t1-protocol: test/s6/t1_protocol.c test/s6/runner.h $(S5_LIB) src/t1/manifest.c src/t1/wasm_asm.c $(HEADERS)
	mkdir -p build
	$(TCC) $(CFLAGS) -o $@ test/s6/t1_protocol.c $(S5_LIB) src/t1/manifest.c src/t1/wasm_asm.c

t1-protocol: build/langc build/t1-verify build/s6-t1-protocol
	build/s6-t1-protocol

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

.PHONY: check-s5 check-s6 check-s7 check-protocol-sanitize check-t2-sanitize $(S5_SAN)
check-s5: protocol-laws $(S5_RUNS) protocol-bindings protocol-admission protocol-evidence protocol-replay protocol-identity

check-s6: t1-laws t1-scalar t1-protocol t1-identity

check-s7: t2-laws t2-audit t2-evm

check-t2-sanitize: build/domain.c build/langc build/t1-verify $(if $(strip $(SQLITE_DIR)),build/signet-db-s6,)
	$(SAN) -o build/t2-laws-san test/s2/check.c $(FRONT) build/domain.c
	build/t2-laws-san s7
	$(SAN) -o build/t1-verify-san test/s6/t1_verify.c $(S5_LIB) src/t1/manifest.c $(S8_VERIFY)
	$(SAN) -o build/t2-audit-san test/s7/t2_audit.c $(T2_CORE) src/proof/s9_channel.c $(S5_LIB) src/t1/manifest.c
	build/t2-audit-san
	$(SAN) -o build/t2-evm-san test/s7/t2_evm.c $(T2_CORE) src/proof/s9_channel.c $(S5_LIB) src/t1/manifest.c
	SIGNET_T1_VERIFY=build/t1-verify-san build/t2-evm-san
	$(SAN) -o build/langc-t2-san $(SRC) build/domain.c
	build/langc build test/s7/t2_policy.lang --t2 --manifest t2FromPolicy --policy-def pol3 -o build/t2-tcc-pol3.json
	build/langc-t2-san build test/s7/t2_policy.lang --t2 --manifest t2FromPolicy --policy-def pol3 -o build/t2-san-pol3.json
	cmp build/t2-tcc-pol3.json build/t2-san-pol3.json
	build/langc build test/s7/t2_policy.lang --t2 --runtime --manifest t2FromPolicy --policy-def pol3 -o build/t2-tcc-pol3.hex
	build/langc-t2-san build test/s7/t2_policy.lang --t2 --runtime --manifest t2FromPolicy --policy-def pol3 -o build/t2-san-pol3.hex
	cmp build/t2-tcc-pol3.hex build/t2-san-pol3.hex

check-t1-sanitize: build/domain.c build/langc build/t1-verify $(if $(strip $(SQLITE_DIR)),check-t1-cross)
	$(SAN) -o build/t1-laws-san test/s2/check.c $(FRONT) build/domain.c
	build/t1-laws-san s6
	$(SAN) -o build/t1-verify-san test/s6/t1_verify.c $(S5_LIB) src/t1/manifest.c $(S8_VERIFY)
	$(SAN) -o build/t1-scalar-san test/s6/t1_scalar.c $(S5_LIB) src/t1/manifest.c src/t1/wasm_asm.c
	build/t1-scalar-san
	$(SAN) -o build/t1-protocol-san test/s6/t1_protocol.c $(S5_LIB) src/t1/manifest.c src/t1/wasm_asm.c
	SIGNET_T1_VERIFY=build/t1-verify-san build/t1-protocol-san
	$(SAN) -DSIGNET_EDITOR -DSIGNET_PROFILE_4 -o build/t1-identity-san test/s3/identity.c $(EDITOR) $(FRONT) build/domain.c
	build/t1-identity-san
	$(SAN) -o build/langc-san $(SRC) build/domain.c
	build/langc build test/s6/t1_full16.lang --protocol --manifest t1Full16 -o build/t1-tcc-full16.mjs
	build/langc-san build test/s6/t1_full16.lang --protocol --manifest t1Full16 -o build/t1-san-full16.mjs
	cmp build/t1-tcc-full16.mjs build/t1-san-full16.mjs
	build/langc build test/s6/t1_full16.lang --protocol --wasi --manifest t1Full16 -o build/t1-tcc-full16.wasm
	build/langc-san build test/s6/t1_full16.lang --protocol --wasi --manifest t1Full16 -o build/t1-san-full16.wasm
	cmp build/t1-tcc-full16.wasm build/t1-san-full16.wasm
	wasm-validate build/t1-san-full16.wasm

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
	$(SAN) -DSIGNET_EDITOR -DSIGNET_PROFILE_3 -o build/protocol-identity-san test/s3/identity.c $(EDITOR) $(S5_FRONT) build/domain.c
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

# S10 uses the same four independently linked readers as the editor checks.
S10_CASES = test/s10/cases.c
S10_HEADERS = test/s10/cases.h $(HEADERS)
S10_FRONT_1 = $(LEGACY_FRONT)
S10_FRONT_2 = $(S4_FRONT)
S10_FRONT_3 = $(S5_FRONT)
S10_FRONT_4 = $(FRONT)
S10_READER = -DSIGNET_EDITOR $(if $(filter 1,$*),,-DSIGNET_PROFILE_$*) \
             -o $@ test/s10/identity.c $(S10_CASES) src/front/format.c $(EDITOR) $(S10_FRONT_$*) build/domain.c
S10_READER_DEPS = test/s10/identity.c $(S10_CASES) src/front/format.c $(FRONT) \
                  $(S10_HEADERS) $(EDITOR) $(EDITOR_HEADERS) build/domain.c
S10_TREES = test/s10/trees.c test/s10/judgments.c $(S10_CASES) src/front/format.c \
            src/front/hints.c $(FRONT) build/domain.c
S10_IDS = $(addprefix build/s10-id-,1 2 3 4)

build/s10-id-%: $(S10_READER_DEPS)
	$(TCC) $(CFLAGS) $(S10_READER)

build/s10-trees: $(S10_TREES) $(S10_HEADERS)
	$(TCC) $(CFLAGS) -o $@ $(S10_TREES)

build/s10-%: test/s10/%.c $(S10_CASES) $(S10_HEADERS) build/domain.c
	$(TCC) $(CFLAGS) -o $@ $< $(S10_CASES)

S10_SMALL = -DARENA_LIMIT_BYTES=1048592
build/langc-s10-small: $(SRC) $(HEADERS) build/domain.c
	$(TCC) $(CFLAGS) $(S10_SMALL) -o $@ $(SRC) build/domain.c

.PHONY: check-s10-format check-s10-json check-s10
check-s10-format: build/langc build/s10-format_cli build/s10-trees $(S10_IDS)
	build/s10-format_cli build/langc build/s10-source.lang build/s10.fmt
	build/s10-trees
	build/s10-id-1
	build/s10-id-2
	build/s10-id-3
	build/s10-id-4

check-s10-json: build/langc build/langc-s10-small build/s10-json
	build/s10-json build/langc build/langc-s10-small build/s10.jsonl

check-s10: check-clang check-s10-format check-s10-json build/s10-artifacts
	build/s10-artifacts build/langc

S10_SAN = $(SAN) -Wextra -Wswitch-enum
S10_SAN_IDS = $(addprefix build/s10-san-id-,1 2 3 4)

build/s10-san-id-%: $(S10_READER_DEPS)
	$(S10_SAN) $(S10_READER)

.PHONY: check-s10-sanitize
check-s10-sanitize: check-s10 $(S10_SAN_IDS)
	$(S10_SAN) -o build/langc-s10-san $(SRC) build/domain.c
	$(S10_SAN) $(S10_SMALL) -o build/langc-s10-small-san $(SRC) build/domain.c
	$(S10_SAN) -o build/s10-format-san test/s10/format_cli.c $(S10_CASES)
	$(S10_SAN) -o build/s10-trees-san $(S10_TREES)
	$(S10_SAN) -o build/s10-json-san test/s10/json.c $(S10_CASES)
	$(S10_SAN) -o build/s10-artifacts-san test/s10/artifacts.c $(S10_CASES)
	build/s10-format-san build/langc-s10-san build/s10-source.lang build/s10-san.fmt
	cmp build/s10.fmt build/s10-san.fmt
	build/s10-json-san build/langc-s10-san build/langc-s10-small-san build/s10-san.jsonl
	cmp build/s10.jsonl build/s10-san.jsonl
	build/s10-trees-san
	build/s10-san-id-1
	build/s10-san-id-2
	build/s10-san-id-3
	build/s10-san-id-4
	build/s10-artifacts-san build/langc-s10-san

S11_MCP = test/s11/mcp.c test/s11/protocol.c $(S10_CASES)
S11_SKILL = test/s11/skill.c $(S10_CASES)
S11_COMPARISON = test/s11/comparison.c $(S10_CASES)
S11_SMALL = $(S10_SMALL) -DSIGNET_MCP_SMALL

build/langc-s11-small: $(SRC) $(HEADERS) build/domain.c
	$(TCC) $(CFLAGS) $(S11_SMALL) -o $@ $(SRC) build/domain.c

build/s11-mcp: $(S11_MCP) test/s11/wire.h test/s10/cases.h | build/langc
	$(TCC) $(CFLAGS) -o $@ $(S11_MCP)

build/s11-skill: $(S11_SKILL) test/s10/cases.h | build/langc
	$(TCC) $(CFLAGS) -o $@ $(S11_SKILL)

.PHONY: check-s11 check-s11-skill check-s11-mcp check-s11-sanitize
check-s11-skill: build/langc build/s11-skill
	build/s11-skill build/langc build/s11.skill

check-s11-mcp: build/langc build/langc-s11-small build/kit/build/langc build/s11-mcp
	build/s11-mcp build/langc build/langc-s11-small build/kit/build/langc build/s11.mcp

build/s11-comparison: $(S11_COMPARISON) test/s10/cases.h | build/langc
	$(TCC) $(CFLAGS) -o $@ $(S11_COMPARISON)

build/s11-comparison-san: $(S11_COMPARISON) test/s10/cases.h | build/langc
	$(S10_SAN) -o $@ $(S11_COMPARISON)

.PHONY: check-s11-comparison
check-s11-comparison: build/langc build/s11-comparison
	build/s11-comparison build/langc build/s11.comparison

check-s11: check-clang dashes check-s11-skill check-s11-mcp check-s11-comparison

check-s11-sanitize: check-s11 build/s11-comparison-san
	$(S10_SAN) -o build/langc-s11-san $(SRC) build/domain.c
	$(S10_SAN) $(S11_SMALL) -o build/langc-s11-small-san $(SRC) build/domain.c
	$(S10_SAN) -o build/s11-skill-san $(S11_SKILL)
	$(S10_SAN) -o build/s11-mcp-san $(S11_MCP)
	build/s11-skill-san build/langc-s11-san build/s11-san.skill
	cmp build/s11.skill build/s11-san.skill
	build/s11-mcp-san build/langc-s11-san build/langc-s11-small-san build/kit/build/langc build/s11-san.mcp
	cmp build/s11.mcp build/s11-san.mcp
	build/s11-comparison-san build/langc-s11-san build/s11-san.comparison
	cmp build/s11.comparison build/s11-san.comparison

S12_TEST = test/s12/replay.c test/s12/schema.c src/mcp/json.c $(S10_CASES)
S12_HEADERS = test/s12/drafts.h src/mcp/json.h test/s10/cases.h

build/s12-replay: $(S12_TEST) $(S12_HEADERS) | build/langc
	$(TCC) $(CFLAGS) -o $@ $(S12_TEST)

.PHONY: check-s12 check-s12-drafts check-s12-sanitize
check-s12: check-clang dashes check-s12-drafts

check-s12-drafts: build/s12-replay build/langc build/langc-s10-small
	build/s12-replay build/langc build/s12.jsonl build/langc-s10-small

check-s12-sanitize: check-s12
	$(S10_SAN) -o build/langc-s12-san $(SRC) build/domain.c
	$(S10_SAN) $(S10_SMALL) -o build/langc-s12-small-san $(SRC) build/domain.c
	$(S10_SAN) -o build/s12-replay-san $(S12_TEST)
	build/s12-replay-san build/langc-s12-san build/s12-san.jsonl build/langc-s12-small-san
	cmp build/s12.jsonl build/s12-san.jsonl

# Offline deployment fixtures. Only the test harness runs the local EVM.
S13_PLAN = src/plan/main.c src/plan/fixtures.c src/plan/evidence.c \
	src/t2/evm_asm.c src/mcp/json.c src/base/merkle.c $(HASH)
S13_PREP = test/s13/prepare.c $(S10_CASES)
S13_TEST = test/s13/check.c src/mcp/json.c $(S10_CASES)
S13_HEADERS = test/s13/samples.h test/s10/cases.h $(HEADERS)
S13_EVM = $(shell command -v evm)

build/signet-plan: $(S13_PLAN) src/plan/plan.h $(HEADERS) | build/langc
	$(TCC) $(CFLAGS) -o $@ $(S13_PLAN)

build/s13-prepare: $(S13_PREP) $(S13_HEADERS) | build/langc
	$(TCC) $(CFLAGS) -o $@ $(S13_PREP)

build/s13-check: $(S13_TEST) $(S13_HEADERS) | build/langc
	$(TCC) $(CFLAGS) -o $@ $(S13_TEST)

.PHONY: plan-testnets plan-fixtures check-s13 check-s13-sanitize
plan-testnets plan-fixtures: build/langc build/signet-plan build/s13-prepare
	build/s13-prepare build/langc "$(S13_EVM)" build/s13 build/signet-plan $(if $(filter plan-testnets,$@),testnets,all)

check-s13: check-clang dashes plan-fixtures build/s13-check
	build/s13-check build/signet-plan build/s13.jsonl build/s13

check-s13-sanitize: check-s13
	$(S10_SAN) -o build/langc-s13-san $(SRC) build/domain.c
	$(S10_SAN) -DPLAN_PREFIX='"build/s13-san"' -o build/signet-plan-san $(S13_PLAN)
	$(S10_SAN) -o build/s13-prepare-san $(S13_PREP)
	$(S10_SAN) -o build/s13-check-san $(S13_TEST)
	build/s13-prepare-san build/langc-s13-san "$(S13_EVM)" build/s13-san build/signet-plan-san all
	build/s13-check-san build/signet-plan-san build/s13-san.jsonl build/s13-san
	cmp build/s13-adiri.json build/s13-san-adiri.json
	cmp build/s13-sepolia.json build/s13-san-sepolia.json
	cmp build/s13-adiri.evm build/s13-san-adiri.evm
	cmp build/s13-sepolia.evm build/s13-san-sepolia.evm
	cmp build/s13-adiri.empty build/s13-san-adiri.empty
	cmp build/s13-sepolia.empty build/s13-san-sepolia.empty
	cmp build/s13-telcoin.json build/s13-san-telcoin.json
	cmp build/s13-ethereum.json build/s13-san-ethereum.json
	cmp build/s13-telcoin.evm build/s13-san-telcoin.evm
	cmp build/s13-ethereum.evm build/s13-san-ethereum.evm
	cmp build/s13-telcoin.empty build/s13-san-telcoin.empty
	cmp build/s13-ethereum.empty build/s13-san-ethereum.empty
	cmp build/s13-adiri.preflight build/s13-san-adiri.preflight
	cmp build/s13-sepolia.preflight build/s13-san-sepolia.preflight
	cmp build/s13-telcoin.preflight build/s13-san-telcoin.preflight
	cmp build/s13-ethereum.preflight build/s13-san-ethereum.preflight
	cmp build/s13-s7.json build/s13-san-s7.json
	cmp build/s13-source.json build/s13-san-source.json
	cmp build/s13.jsonl build/s13-san.jsonl

# Optional, offline comparison tools. Each expression or test owns its assertions.
RUSTC ?= rustc
PYTHON ?= python3
PYTHON_CONFIG ?= python3-config
S11_TASKS = field quorum history
S11_PY = $(addprefix check-s11-python-,$(S11_TASKS))
S11_RS = $(addprefix check-s11-rust-,$(S11_TASKS))

.PHONY: check-s11-languages $(S11_PY) $(S11_RS)
$(S11_PY): check-s11-python-%: docs/tokens/%-python.md
	$(PYTHON) -I -B -m doctest -v $<

$(S11_RS): check-s11-rust-%: docs/tokens/%.rs | build/langc
	$(RUSTC) --edition=2021 -D warnings --test $< -o build/s11-$*
	build/s11-$* --exact vectors

check-s11-languages: $(S11_PY) $(S11_RS)

S11_COUNTER = $(shell $(PYTHON_CONFIG) --includes) -o $@ $< $(shell $(PYTHON_CONFIG) --embed --ldflags)
build/s11-tokens: test/s11/tokenizer.c | build/langc
	$(CC) $(CFLAGS) -Wextra -Wswitch-enum $(S11_COUNTER)

build/s11-tokens-san: test/s11/tokenizer.c | build/langc
	$(S10_SAN) $(S11_COUNTER)

.PHONY: check-s11-tokens check-s11-tokens-sanitize
check-s11-tokens: check-s11-comparison check-s11-languages build/s11-tokens
	build/s11-comparison --tokens build/s11-tokens "$(RANKS)"

check-s11-tokens-sanitize: check-s11-tokens build/s11-tokens-san build/s11-comparison-san
	build/s11-comparison-san --tokens build/s11-tokens-san "$(RANKS)"

check-clang: build/domain.c
	$(CC) $(CLANG_FLAGS) src/plan/*.c test/s13/*.c
	$(CC) $(CLANG_FLAGS) test/s12/*.c
	$(CC) $(CLANG_FLAGS) $(filter-out test/s11/tokenizer.c,$(wildcard test/s11/*.c))
	$(CC) $(CLANG_FLAGS) -DSIGNET_KIT $(KIT) build/domain.c
	$(CC) $(CLANG_FLAGS) $(filter-out test/s10/identity.c,$(wildcard test/s10/*.c))
	$(CC) $(CLANG_FLAGS) -DSIGNET_EDITOR test/s10/identity.c
	$(CC) $(CLANG_FLAGS) $(S9_SRC)
	$(CC) $(CLANG_FLAGS) -DSIGNET_WORK_TEST $(S9_SRC) $(wildcard test/s8/*.c) $(wildcard test/s9/*.c)
	$(CC) $(CLANG_FLAGS) $(wildcard test/s7/*.c)
	$(CC) $(CLANG_FLAGS) $(wildcard test/s6/*.c)
	$(CC) $(CLANG_FLAGS) $(wildcard test/s5/*.c)
	$(CC) $(CLANG_FLAGS) $(filter-out test/s4/editor.c,$(wildcard test/s4/*.c))
	$(CC) $(CLANG_FLAGS) test/s2/check.c test/s2/interval.c test/s2/history.c test/s2/evidence.c test/s2/bytes.c test/s2/replay.c test/kit.c test/s3/cli.c
	$(CC) $(CLANG_FLAGS) $(SRC) build/domain.c
	$(CC) $(CLANG_FLAGS) $(FRONT_TOOL)
	$(CC) $(CLANG_FLAGS) -DSIGNET_COMPARISON src/base/hash.c
	$(CC) $(CLANG_FLAGS) -DSIGNET_WORK_TEST src/base/hash.c src/kernel/kernel.c
	$(CC) $(CLANG_FLAGS) -DSIGNET_EDITOR test/s3/identity.c $(EDITOR) $(LEGACY_FRONT) build/domain.c
	$(CC) $(CLANG_FLAGS) -DSIGNET_EDITOR -DSIGNET_PROFILE_2 test/s3/identity.c $(EDITOR) $(S4_FRONT) build/domain.c
	$(CC) $(CLANG_FLAGS) -DSIGNET_EDITOR -DSIGNET_PROFILE_3 test/s3/identity.c $(EDITOR) $(S5_FRONT) build/domain.c
	$(CC) $(CLANG_FLAGS) -DSIGNET_EDITOR -DSIGNET_PROFILE_4 test/s3/identity.c $(EDITOR) $(FRONT) build/domain.c

build/kit/build/langc: $(KIT) $(HEADERS) build/domain.c
	mkdir -p build/kit/build
	$(TCC) $(CFLAGS) -DSIGNET_KIT -o $@ $(KIT) build/domain.c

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

check: build/langc build/fronttool check-clang laws evidence replay cli dashes check-s4 check-s5 check-s6 check-s7 check-s8 check-s9 check-s10 check-s11 check-s12 check-s13 \
       build/kit/build/langc build/kit/test build/kit/examples \
       $(if $(strip $(SQLITE_DIR)),check-s3 check-base-editor check-protocol-editor check-t1-editor,identity)
	$(MAKE) -C build/kit -f ../../Makefile kit-tests
	build/fronttool

clean:
	rm -rf build
