// Fuzz the BBS signature C API (include/mcl/bbs.h) on BLS12-381:
// bbsDeserialize{PublicKey,Signature,SecretKey}, bbsVerify, bbsProofVerify and
// bbsKeyGen. The input is split into length-prefixed fields.
#include <mcl/bbs.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <vector>

static const uint32_t maxMsgN = 8;

extern "C" int LLVMFuzzerInitialize(int *, char ***)
{
	if (mclBn_init(MCL_BLS12_381, MCLBN_COMPILED_TIME_VAR) != 0) abort();
	if (!bbsInit(BBS_BLS12381_SHA256, maxMsgN)) abort();
	return 0;
}

struct Reader {
	const uint8_t *p; size_t n;
	uint8_t u8() { if (n == 0) return 0; n--; return *p++; }
	uint16_t u16() { uint16_t v = u8(); return v | (uint16_t(u8()) << 8); }
	const uint8_t *take(size_t &len) { if (len > n) len = n; const uint8_t *r = p; p += len; n -= len; return r; }
};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	Reader r = { data, size };
	const uint8_t sel = r.u8();
	if (sel % 3 == 2) {
		// key generation from fuzzed key material / info / dst
		size_t kmLen = r.u16(), infoLen = r.u16();
		const uint8_t *km = r.take(kmLen);
		const uint8_t *info = r.take(infoLen);
		size_t dstLen = r.n;
		const uint8_t *dst = r.take(dstLen);
		bbsSecretKey sec;
		if (bbsKeyGen(&sec, km, kmLen, info, infoLen, (sel & 8) ? dst : NULL, (sel & 8) ? dstLen : 0)) {
			bbsPublicKey pub;
			bbsGetPublicKey(&pub, &sec);
		}
		return 0;
	}
	size_t pubLen = bbsGetPublicKeySerializeByteSize();
	const uint8_t *pubBuf = r.take(pubLen);
	bbsPublicKey pub;
	if (bbsDeserializePublicKey(&pub, pubBuf, pubLen) == 0) return 0;
	size_t hdrLen = r.u8();
	const uint8_t *hdr = r.take(hdrLen);
	uint32_t msgN = r.u8() % (maxMsgN + 1);
	std::vector<uint32_t> msgSize(msgN + 1);
	std::vector<uint8_t> msgs;
	for (uint32_t i = 0; i < msgN; i++) {
		size_t len = r.u8();
		const uint8_t *m = r.take(len);
		msgSize[i] = (uint32_t)len;
		msgs.insert(msgs.end(), m, m + len);
	}
	msgs.push_back(0);
	if (sel % 3 == 0) {
		size_t sigLen = bbsGetSignatureSerializeByteSize();
		const uint8_t *sigBuf = r.take(sigLen);
		bbsSignature sig;
		if (bbsDeserializeSignature(&sig, sigBuf, sigLen) == 0) return 0;
		bbsVerify(&sig, &pub, hdr, hdrLen, msgs.data(), msgSize.data(), msgN);
	} else {
		// disclosed indexes, presentation header, then the proof is the rest
		std::vector<uint32_t> idx(msgN + 1);
		for (uint32_t i = 0; i < msgN; i++) idx[i] = r.u8();
		size_t phLen = r.u8();
		const uint8_t *ph = r.take(phLen);
		size_t proofLen = r.n;
		const uint8_t *proof = r.take(proofLen);
		bbsProofVerify(&pub, proof, proofLen, hdr, hdrLen, ph, phLen, msgs.data(), msgSize.data(), idx.data(), msgN);
	}
	return 0;
}
