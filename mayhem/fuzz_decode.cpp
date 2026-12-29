// libFuzzer harness: the string/hex parsers that take untrusted text from RPC, config and
// addresses: base58(check), bech32, DecodeDestination, script ASM, raw tx/block hex,
// money/fixed-point amounts, base64, subnets and the UniValue JSON reader.
#include <base58.h>
#include <bech32.h>
#include <chainparams.h>
#include <core_io.h>
#include <key_io.h>
#include <netbase.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <univalue.h>
#include <util/moneystr.h>
#include <util/system.h>
#include <util/strencodings.h>

#include <functional>
#include <string>
#include <vector>

// util/system.h declares this; normally the GUI/daemon defines it
const std::function<std::string(const char*)> G_TRANSLATION_FUN = nullptr;

extern "C" int LLVMFuzzerInitialize(int*, char***)
{
    SelectParams(CBaseChainParams::MAIN);
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    const std::string s(reinterpret_cast<const char*>(data), size);

    std::vector<unsigned char> v;
    if (DecodeBase58(s, v)) {
        // round trip: decoding what we encoded gives the same bytes
        std::vector<unsigned char> v2;
        if (!DecodeBase58(EncodeBase58(v), v2) || v2 != v) __builtin_trap();
    }
    (void)DecodeBase58Check(s, v);

    auto bech = bech32::Decode(s);
    if (!bech.first.empty()) {
        if (bech32::Decode(bech32::Encode(bech.first, bech.second)).first != bech.first) __builtin_trap();
    }

    CTxDestination dest = DecodeDestination(s);
    if (IsValidDestination(dest)) {
        if (DecodeDestination(EncodeDestination(dest)) != dest) __builtin_trap();
    }

    try { (void)ParseScript(s); } catch (const std::runtime_error&) {}

    CMutableTransaction tx;
    (void)DecodeHexTx(tx, s, true, true);
    CBlock block;
    (void)DecodeHexBlk(block, s);
    CBlockHeader header;
    (void)DecodeHexBlockHeader(header, s);

    CAmount amount;
    (void)ParseMoney(s, amount);
    int64_t fp;
    (void)ParseFixedPoint(s, size % 9, &fp);
    (void)ParseHex(s);
    bool invalid;
    (void)DecodeBase64(s, &invalid);
    CSubNet subnet;
    (void)LookupSubNet(s.c_str(), subnet);

    UniValue uv;
    if (uv.read(s)) (void)uv.write();
    return 0;
}
