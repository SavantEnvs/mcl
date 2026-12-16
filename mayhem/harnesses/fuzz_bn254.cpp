// Fuzz the BN254 pairing path of the C API (EIP-196/197 style inputs, as in
// sample/eip-196.cpp): 64-byte big-endian affine G1 points, 128-byte G2 points
// and 32-byte scalars are parsed with mclBnFp_setStr(SERIALIZE|BIG_ENDIAN),
// then fed to mclBn_pairing, mclBn_millerLoopVec + finalExp, G1/G2 mulVec and
// G1 Lagrange interpolation.
#include <mcl/bn_c384_256.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static const int ioMode = MCLBN_IO_SERIALIZE | MCLBN_IO_BIG_ENDIAN;
static const size_t maxN = 4;

extern "C" int LLVMFuzzerInitialize(int *, char ***)
{
	if (mclBn_init(MCL_BN254, MCLBN_COMPILED_TIME_VAR) != 0) abort();
	return 0;
}

static bool allZero(const uint8_t *p, size_t n)
{
	for (size_t i = 0; i < n; i++) if (p[i]) return false;
	return true;
}

static bool readFp(mclBnFp *x, const uint8_t *p)
{
	return mclBnFp_setStr(x, (const char *)p, 32, ioMode) == 0;
}

static bool readG1(mclBnG1 *P, const uint8_t *p)
{
	if (allZero(p, 64)) { mclBnG1_clear(P); return true; }
	if (!readFp(&P->x, p) || !readFp(&P->y, p + 32)) return false;
	mclBnFp_setInt32(&P->z, 1);
	return mclBnG1_isValid(P) != 0;
}

static bool readG2(mclBnG2 *Q, const uint8_t *p)
{
	if (allZero(p, 128)) { mclBnG2_clear(Q); return true; }
	// EIP-197 order: x.im, x.re, y.im, y.re
	if (!readFp(&Q->x.d[1], p) || !readFp(&Q->x.d[0], p + 32)) return false;
	if (!readFp(&Q->y.d[1], p + 64) || !readFp(&Q->y.d[0], p + 96)) return false;
	mclBnFp_setInt32(&Q->z.d[0], 1);
	mclBnFp_clear(&Q->z.d[1]);
	return mclBnG2_isValid(Q) != 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (size < 1) return 0;
	const uint8_t sel = data[0];
	data++; size--;
	mclBn_verifyOrderG1(1);
	mclBn_verifyOrderG2(1);
	mclBnG1 P[maxN];
	mclBnG2 Q[maxN];
	mclBnFr s[maxN];
	size_t n = 0;
	// records of (G1, G2, scalar) = 64 + 128 + 32 bytes
	while (n < maxN && size >= 224) {
		if (!readG1(&P[n], data) || !readG2(&Q[n], data + 64)) return 0;
		if (mclBnFr_setBigEndianMod(&s[n], data + 192, 32) != 0) return 0;
		data += 224; size -= 224; n++;
	}
	if (n == 0) return 0;
	mclBnGT e, f;
	switch (sel % 4) {
	case 0:
		mclBn_pairing(&e, &P[0], &Q[0]);
		mclBn_millerLoopVec(&f, P, Q, 1);
		mclBn_finalExp(&f, &f);
		if (!mclBnGT_isEqual(&e, &f)) abort(); // both pairing paths must agree
		break;
	case 1:
		mclBn_millerLoopVec(&e, P, Q, n);
		mclBn_finalExp(&e, &e);
		break;
	case 2: {
		mclBnG1 R; mclBnG2 T;
		mclBnG1_mulVec(&R, P, s, n);
		mclBnG2_mulVec(&T, Q, s, n);
		break;
	}
	case 3: {
		mclBnG1 R;
		mclBn_G1LagrangeInterpolation(&R, s, P, n);
		mclBnFr y;
		mclBn_FrLagrangeInterpolation(&y, s, s, n);
		break;
	}
	}
	return 0;
}
