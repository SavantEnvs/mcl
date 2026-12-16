// Fuzz hash-to-curve on BLS12-381: mclBnG1/G2_hashAndMapToWithDst (any DST
// length, including > 255 which goes through expand_message_xmd's long-DST
// path), mclBnG1/G2_setDst + hashAndMapTo, mclBnFr/Fp_setHashOf and
// mclBnFp_mapToG1 / mclBnFp2_mapToG2.
// Input: [mode byte][dstLen lo][dstLen hi][dst bytes...][message...]
#include <mcl/bn_c384_256.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static const char defaultDst[] = "BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";

extern "C" int LLVMFuzzerInitialize(int *, char ***)
{
	if (mclBn_init(MCL_BLS12_381, MCLBN_COMPILED_TIME_VAR) != 0) abort();
	return 0;
}

static const int modes[] = {
	MCL_MAP_TO_MODE_HASH_TO_CURVE, MCL_MAP_TO_MODE_ORIGINAL, MCL_MAP_TO_MODE_TRY_AND_INC,
	MCL_MAP_TO_MODE_ETH2, MCL_MAP_TO_MODE_WB19, MCL_MAP_TO_MODE_HASH_TO_CURVE_06,
	MCL_MAP_TO_MODE_ETH2_LEGACY,
};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (size < 3) return 0;
	const uint8_t sel = data[0];
	size_t dstLen = data[1] | (size_t(data[2]) << 8);
	data += 3; size -= 3;
	if (dstLen > size) dstLen = size;
	const char *dst = (const char *)data;
	const uint8_t *msg = data + dstLen;
	const size_t msgLen = size - dstLen;

	// global state: reset every input
	mclBn_setMapToMode(MCL_MAP_TO_MODE_HASH_TO_CURVE);
	mclBnG1_setDst(defaultDst, sizeof(defaultDst) - 1);
	mclBnG2_setDst(defaultDst, sizeof(defaultDst) - 1);

	mclBnG1 P;
	mclBnG2 Q;
	switch (sel % 4) {
	case 0:
		if (mclBnG1_hashAndMapToWithDst(&P, msg, msgLen, dst, dstLen) == 0) {
			if (!mclBnG1_isValid(&P)) abort();
		}
		if (mclBnG2_hashAndMapToWithDst(&Q, msg, msgLen, dst, dstLen) == 0) {
			if (!mclBnG2_isValid(&Q)) abort();
		}
		break;
	case 1:
		if (mclBnG1_setDst(dst, dstLen) == 0) mclBnG1_hashAndMapTo(&P, msg, msgLen);
		if (mclBnG2_setDst(dst, dstLen) == 0) mclBnG2_hashAndMapTo(&Q, msg, msgLen);
		break;
	case 2: {
		mclBnFr r;
		mclBnFp x;
		mclBnFr_setHashOf(&r, msg, msgLen);
		mclBnFp_setHashOf(&x, msg, msgLen);
		mclBnFp_mapToG1(&P, &x);
		mclBnFp2 x2;
		mclBnFp_setHashOf(&x2.d[0], dst, dstLen);
		x2.d[1] = x;
		mclBnFp2_mapToG2(&Q, &x2);
		break;
	}
	case 3: {
		int mode = modes[(sel >> 2) % (sizeof(modes) / sizeof(modes[0]))];
		if (mclBn_setMapToMode(mode) == 0) {
			mclBnG1_hashAndMapTo(&P, msg, msgLen);
			mclBnG2_hashAndMapTo(&Q, msg, msgLen);
		}
		break;
	}
	}
	return 0;
}
