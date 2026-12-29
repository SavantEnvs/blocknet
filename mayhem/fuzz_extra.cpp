// libFuzzer harnesses for the Blocknet-specific and BIP157/37 input surfaces that the upstream
// test/fuzz/deserialize.cpp does not cover. One source, one -D macro per target (same pattern as
// upstream's deserialize.cpp):
//   XBRIDGE_PACKET           XBridgePacket::copyFrom + accessors + signature verify (P2P xbridge payload)
//   PROPOSAL_DESERIALIZE     governance::Proposal unserialize (network message / disk)
//   VOTE_DESERIALIZE         governance::Vote unserialize (NOT built as a target: upstream hang, see known-findings/)
//   BLOCKFILTER_DESERIALIZE  BlockFilter (GCSFilter) unserialize + hashing ("cfilter" message)
//   MERKLEBLOCK_DESERIALIZE  CMerkleBlock unserialize + CPartialMerkleTree::ExtractMatches
//   PARTIALMERKLETREE_DESERIALIZE  CPartialMerkleTree unserialize + ExtractMatches
#include <blockfilter.h>
#include <governance/governance.h>
#include <merkleblock.h>
#include <pubkey.h>
#include <streams.h>
#include <util/memory.h>
#include <version.h>

#include <xbridge/xbridgepacket.h>

#include <cstdint>
#include <vector>

#ifdef XBRIDGE_PACKET
// The xbridge logger (xbridge/util/logger.cpp) appends every message to a file under the data dir
// and drags in the whole GUI connector. Logging is not the code under test: provide an in-memory
// LOG so the packet code runs without writing files (no state kept across inputs).
LOG::LOG(const char reason) : m_r(reason) {}
LOG::~LOG() {}
std::string LOG::logFileName() { return std::string(); }
std::string LOG::m_logFileName;
#endif

extern "C" int LLVMFuzzerInitialize(int*, char***)
{
    static const auto verify_handle = MakeUnique<ECCVerifyHandle>();
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
#ifdef XBRIDGE_PACKET
    std::vector<unsigned char> buf(data, data + size);
    XBridgePacket pkt;
    // copyFrom's own contract: at least headerSize bytes and size field == remaining bytes.
    if (!pkt.copyFrom(buf)) return -1;
    (void)pkt.command();
    (void)pkt.version();
    (void)pkt.size();
    (void)pkt.allSize();
    (void)pkt.pubkey();
    (void)pkt.signature();
    if (pkt.size() > 0) {
        volatile unsigned char first = pkt.data()[0];
        (void)first;
    }
    pkt.verify();
    pkt.verify(std::vector<unsigned char>(pkt.pubkey(), pkt.pubkey() + XBridgePacket::pubkeySize));
    return 0;
#else
    CDataStream ds(std::vector<unsigned char>(data, data + size), SER_NETWORK, INIT_PROTO_VERSION);
    try {
        int nVersion;
        ds >> nVersion;
        ds.SetVersion(nVersion);
    } catch (const std::ios_base::failure&) {
        return 0;
    }
    try {
#if PROPOSAL_DESERIALIZE
        gov::Proposal p;
        ds >> p;
        (void)p.getHash();
        (void)p.getHash(false);
#elif VOTE_DESERIALIZE
        gov::Vote v;
        ds >> v;
        (void)v.getHash(false);
#elif BLOCKFILTER_DESERIALIZE
        BlockFilter bf;
        ds >> bf;
        (void)bf.GetHash();
        (void)bf.ComputeHeader(uint256());
#elif MERKLEBLOCK_DESERIALIZE
        CMerkleBlock mb;
        ds >> mb;
        std::vector<uint256> matches;
        std::vector<unsigned int> idx;
        (void)mb.txn.ExtractMatches(matches, idx);
#elif PARTIALMERKLETREE_DESERIALIZE
        CPartialMerkleTree pmt;
        ds >> pmt;
        std::vector<uint256> matches;
        std::vector<unsigned int> idx;
        (void)pmt.ExtractMatches(matches, idx);
#else
#error Need at least one fuzz target to compile
#endif
    } catch (const std::ios_base::failure&) {
        return 0;
    }
    return 0;
#endif
}
