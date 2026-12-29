#!/usr/bin/env bash
#
# mayhem/build.sh — build this repo's fuzz harness(es). EDIT per repo.
#
# Runs inside the commit image (mayhem/Dockerfile) as `mayhem` in /mayhem. The base image
# (ghcr.io/savantenvs/base) already exports the build contract — use these, don't redefine:
#   CC, CXX             stock clang / clang++
#   LIB_FUZZING_ENGINE  -fsanitize=fuzzer   (link into each harness that has a LLVMFuzzer entry)
#   SANITIZER_FLAGS     -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer
#                       (ASan + UBSan, both set to HALT — so Mayhem catches memory AND UB defects)
#   DEBUG_FLAGS         -g -gdwarf-3   (DWARF debug info — always on for fuzz/standalone builds,
#                       independent of the sanitizer off-switch; DWARF version must be < 4)
#   RUST_DEBUG_FLAGS    -C debuginfo=2 -C force-frame-pointers=yes -C llvm-args=-gdwarf-3
#                       (thread through RUSTFLAGS on every cargo-fuzz build)
#   GO_DEBUG_FLAGS      -gcflags=all=-N -l
#                       (thread through go build / go-fuzz-build so the linked ELF keeps symbols)
#   SRC                 /mayhem (the repo source)
#
# Contract: build EVERYTHING here — one runnable binary per fuzz harness, AND the project's test
# suite (so mayhem/test.sh only has to RUN it, never compile). Keep it ADDITIVE (build upstream as
# upstream documents; don't edit upstream files). IMPORTANT: build the PROJECT ITSELF with
# $SANITIZER_FLAGS and $DEBUG_FLAGS (not just the harness) so the fuzzed code is instrumented
# AND carries DWARF < 4 symbols — otherwise ASan/UBSan only see the harness, not the library
# you're trying to find bugs in, and backtraces won't resolve project source lines. Build the TEST
# suite with the project's NORMAL flags (a clean, independent build) so test.sh stays an honest
# functional oracle and won't false-fail on benign UB. Leave the test binary/runner where test.sh
# expects it.
set -euo pipefail

# clang rejects SOURCE_DATE_EPOCH='' (empty) — it must be unset or a valid integer.
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

# Build knobs come from the ENVIRONMENT (overridable), with sane defaults — no if-statements,
# just parameter-expansion fallbacks. Default sanitizers are the base's ASan+UBSan (halting); override
# per build via the Dockerfile's `--build-arg SANITIZER_FLAGS="..."`.
# NB: SANITIZER_FLAGS uses `=` (no colon) on purpose — `=` only fills when the var is UNSET, so an
# explicit EMPTY value (`--build-arg SANITIZER_FLAGS=`) is honored and builds with NO sanitizers
# (useful when you want the program's natural crash / full backtrace, not an ASan report). The other
# knobs use `:=` (default on empty too). MAYHEM_JOBS sets build parallelism (falls back to nproc).
: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
# DEBUG_FLAGS carries DWARF debug info INDEPENDENTLY of the sanitizer off-switch (so an empty
# SANITIZER_FLAGS still yields DWARF symbols). DWARF MUST be < 4 (Mayhem triage can't read >=4); clang-19's
# plain `-g` emits DWARF-5, so `-gdwarf-3` is explicit. Apply $DEBUG_FLAGS to the fuzz/harness/standalone
# builds (NOT the test/oracle build). Rust/Go carry the same intent via their language flags below.
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${RUST_DEBUG_FLAGS:=-C debuginfo=2 -C force-frame-pointers=yes -C llvm-args=-gdwarf-3}"
: "${GO_DEBUG_FLAGS:=-gcflags=all=-N -l}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
# COVERAGE_FLAGS: empty by default → no effect on the normal oracle build. Set it via the Dockerfile's
# `--build-arg COVERAGE_FLAGS="-fprofile-instr-generate -fcoverage-mapping"` to instrument the TEST
# build for source-coverage measurement (how much of the project the test suite actually exercises —
# a quality signal for the oracle; complements the anti-reward-hack sabotage check). APPEND it to the
# test build's compile+link flags in step 3 (NOT the fuzz build); after `test.sh` runs, merge with
# `llvm-profdata` and report with `llvm-cov`. Empty value is honored (`=`, not `:=`).
: "${COVERAGE_FLAGS=}"
export SANITIZER_FLAGS DEBUG_FLAGS RUST_DEBUG_FLAGS GO_DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"

# Modern libstdc++ no longer pulls these in transitively; upstream (Bitcoin Core 0.19 base) forgot them.
# Injected with -include so no upstream file is edited.
COMPAT="-include array -include deque -include cstdint -include limits -include stdexcept"
CFG_ARGS="--disable-wallet --disable-bench --with-utils=no --with-daemon=no --with-libs=no --with-gui=no \
  --disable-zmq --without-miniupnpc --disable-ccache --disable-shared --disable-man --enable-tests"

TARGETS="address_deserialize addrman_deserialize banentry_deserialize block_deserialize blockheader_deserialize
 blocklocator_deserialize blockmerkleroot blocktransactions_deserialize blocktransactionsrequest_deserialize
 blockundo_deserialize bloomfilter_deserialize coins_deserialize diskblockindex_deserialize inv_deserialize
 messageheader_deserialize netaddr_deserialize script_flags service_deserialize transaction_deserialize
 txoutcompressor_deserialize txundo_deserialize"

# autogen output (configure, Makefile.in) is gitignored upstream, so recreate it after a `git clean -ffdX`.
[ -x ./configure ] || ./autogen.sh

FB="$SRC/mayhem/build-fuzz"   # sanitized + libFuzzer-instrumented tree
TB="$SRC/mayhem/build-tests"  # normal-flags tree for the oracle
mkdir -p "$FB" "$TB"
export ASAN_OPTIONS=detect_leaks=0   # configure's conftest programs only

# ---- 1) sanitized build of the project's C++ libs + the 21 upstream fuzz targets -------------------
FUZZ_CXXFLAGS="$SANITIZER_FLAGS $DEBUG_FLAGS -O1 -fsanitize-coverage=inline-8bit-counters,indirect-calls,trace-cmp,pc-table"
if [ ! -f "$FB/Makefile" ]; then
  (cd "$FB" && "$SRC/configure" $CFG_ARGS --enable-fuzz CC="$CC" CXX="$CXX" \
     CFLAGS="$SANITIZER_FLAGS $DEBUG_FLAGS -O1" CXXFLAGS="$FUZZ_CXXFLAGS" LDFLAGS="$SANITIZER_FLAGS")
  # -include breaks configure's conftest programs, so add it to the generated Makefile instead
  sed -i "s|^CXXFLAGS = .*|& $COMPAT|" "$FB/src/Makefile"
fi
cd "$FB/src"
make -j"$MAYHEM_JOBS" $(for t in $TARGETS; do echo test/fuzz/$t; done)

$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c "$SRC/mayhem/lsan_off.cc" -o "$FB/lsan_off.o"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$FB/standalone_main.o"

for t in $TARGETS; do
  # fuzzer binary
  rm -f "test/fuzz/$t"
  make test/fuzz/$t LDFLAGS="$SANITIZER_FLAGS $LIB_FUZZING_ENGINE $FB/lsan_off.o"
  cp "test/fuzz/$t" "/mayhem/$t"
  # standalone reproducer (run-once driver, no libFuzzer runtime)
  rm -f "test/fuzz/$t"
  make test/fuzz/$t LDFLAGS="$SANITIZER_FLAGS $FB/standalone_main.o $FB/lsan_off.o"
  cp "test/fuzz/$t" "/mayhem/$t-standalone"
done

# ---- 2) new harness: text parsers (base58/bech32/addresses/script ASM/tx hex/money/JSON) ------------
make -j"$MAYHEM_JOBS" libbitcoin_common.a libbitcoin_util.a libbitcoin_consensus.a \
  crypto/libbitcoin_crypto_base.a crypto/libbitcoin_crypto_sse41.a crypto/libbitcoin_crypto_avx2.a \
  crypto/libbitcoin_crypto_shani.a crypto/libbitcoin_crypto_blocknet.a \
  univalue/libunivalue.la secp256k1/libsecp256k1.la
INC="-I$SRC/src -I$FB/src -I$FB/src/config -I$SRC/src/univalue/include -I$SRC/src/secp256k1/include -DBOOST_SP_USE_STD_ATOMIC -DBOOST_AC_USE_STD_ATOMIC -pthread"
LIBS="$FB/src/libbitcoin_common.a $FB/src/libbitcoin_util.a $FB/src/libbitcoin_consensus.a \
  $FB/src/crypto/libbitcoin_crypto_base.a $FB/src/crypto/libbitcoin_crypto_sse41.a $FB/src/crypto/libbitcoin_crypto_avx2.a \
  $FB/src/crypto/libbitcoin_crypto_shani.a $FB/src/crypto/libbitcoin_crypto_blocknet.a \
  $FB/src/univalue/.libs/libunivalue.a $FB/src/secp256k1/.libs/libsecp256k1.a \
  -lboost_system -lboost_filesystem -lboost_thread -lboost_chrono -lboost_date_time -lcrypto -lpthread"
$CXX -std=c++17 $SANITIZER_FLAGS $DEBUG_FLAGS -O1 $COMPAT $INC $LIB_FUZZING_ENGINE \
  "$SRC/mayhem/fuzz_decode.cpp" "$FB/lsan_off.o" $LIBS -o /mayhem/fuzz_decode
$CXX -std=c++17 $SANITIZER_FLAGS $DEBUG_FLAGS -O1 $COMPAT $INC \
  "$SRC/mayhem/fuzz_decode.cpp" "$FB/standalone_main.o" "$FB/lsan_off.o" $LIBS -o /mayhem/fuzz_decode-standalone

# ---- 2b) Blocknet/BIP157/BIP37 surfaces upstream's deserialize.cpp lacks (one source, one -D per target) ---
# libbitcoin_server.a comes first so the archive members are only pulled in as needed.
make -j"$MAYHEM_JOBS" libbitcoin_server.a
XINC="$INC -DHAVE_CONFIG_H -I$SRC/src/leveldb/include"
XLIBS="$FB/src/libbitcoin_server.a $LIBS"
# VOTE_DESERIALIZE is deliberately not built: gov::Vote::Unserialize hangs/overflows on almost every mutated input
# (std::array<unsigned char,12> reader, serialize.h:808); see mayhem/known-findings/vote-deserialize/.
EXTRA="xbridge_packet:XBRIDGE_PACKET proposal_deserialize:PROPOSAL_DESERIALIZE
 blockfilter_deserialize:BLOCKFILTER_DESERIALIZE merkleblock_deserialize:MERKLEBLOCK_DESERIALIZE
 partialmerkletree_deserialize:PARTIALMERKLETREE_DESERIALIZE"
for e in $EXTRA; do
  t=${e%%:*}; m=${e##*:}
  # XBridgePacket lives in xbridge/xbridgepacket.cpp; build just that file (xbridgeapp.cpp does not compile
  # against boost 1.83 and the packet parser does not need it).
  SRCS="$SRC/mayhem/fuzz_extra.cpp"
  [ "$m" = XBRIDGE_PACKET ] && SRCS="$SRCS $SRC/src/xbridge/xbridgepacket.cpp"
  $CXX -std=c++17 $SANITIZER_FLAGS $DEBUG_FLAGS -O1 $COMPAT $XINC -D$m=1 $LIB_FUZZING_ENGINE \
    $SRCS "$FB/lsan_off.o" $XLIBS -o "/mayhem/$t"
  $CXX -std=c++17 $SANITIZER_FLAGS $DEBUG_FLAGS -O1 $COMPAT $XINC -D$m=1 \
    $SRCS "$FB/standalone_main.o" "$FB/lsan_off.o" $XLIBS -o "/mayhem/$t-standalone"
done

# ---- 3) upstream's Boost suite (test/test_blocknet, 305+ test cases) with the project's NORMAL flags -------------
if [ ! -f "$TB/Makefile" ]; then
  (cd "$TB" && env -u CFLAGS -u CXXFLAGS -u LDFLAGS "$SRC/configure" $CFG_ARGS CC="$CC" CXX="$CXX" \
     CFLAGS="-O1 $COVERAGE_FLAGS" CXXFLAGS="-O1 $COVERAGE_FLAGS" LDFLAGS="$COVERAGE_FLAGS")
  # -I src/xbridge: lets the patched xbridgeapp.cpp copy below find its quote-included headers
  sed -i "s|^CXXFLAGS = .*|& $COMPAT -I$SRC/src/xbridge|" "$TB/src/Makefile"
fi
cd "$TB/src"
# xbridge/xbridgeapp.cpp does not compile against boost 1.83: boost::posix_time::seconds() no longer takes the
# unnamed-enum TIMER_INTERVAL. The test binary links libxbridge, so compile a copy of that one file with the
# argument cast to long. make prefers xbridge/xbridgeapp.cpp in this build dir over the one in the source tree,
# so upstream's file is untouched.
mkdir -p xbridge
sed 's/boost::posix_time::seconds(TIMER_INTERVAL)/boost::posix_time::seconds(static_cast<long>(TIMER_INTERVAL))/' \
  "$SRC/src/xbridge/xbridgeapp.cpp" > xbridge/xbridgeapp.cpp
make -j"$MAYHEM_JOBS" test/test_blocknet
cp test/test_blocknet /mayhem/test_blocknet
