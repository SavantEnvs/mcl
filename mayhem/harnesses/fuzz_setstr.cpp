// Fuzz the text parsers of the BLS12-381 C API: mclBn{Fr,Fp,G1,G2,GT}_setStr
// with an ioMode chosen from the input (decimal/hex/binary/prefixed bases,
// EC affine/projective, serialize, serialize-hex-str, big-endian), and
// mclBn{Fr,Fp}_set{Little,Big}EndianMod. A successfully parsed value is
// printed with getStr and must parse back to the same value.
#include <mcl/bn_c384_256.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

extern "C" int LLVMFuzzerInitialize(int *, char ***)
{
	if (mclBn_init(MCL_BLS12_381, MCLBN_COMPILED_TIME_VAR) != 0) abort();
	return 0;
}

static const int ioModes[] = {
	0, 2, 10, 16, 2 | 128 /*prefix*/, 16 | 128,
	MCLBN_IO_EC_AFFINE | 10, MCLBN_IO_EC_PROJ | 10, MCLBN_IO_EC_PROJ | 16,
	MCLBN_IO_SERIALIZE, MCLBN_IO_SERIALIZE_HEX_STR,
	MCLBN_IO_BIG_ENDIAN | MCLBN_IO_SERIALIZE, 16 | MCLBN_IO_BIG_ENDIAN,
	32 /* IoArray */, 64 /* IoArrayRaw */,
};

#define ROUND_TRIP(T, x, mode) do { \
	char out[4096]; \
	mclSize m = mclBn##T##_getStr(out, sizeof(out), &x, mode); \
	if (m > 0) { \
		mclBn##T y; \
		if (mclBn##T##_setStr(&y, out, m, mode) != 0) abort(); \
		if (!mclBn##T##_isEqual(&x, &y)) abort(); \
	} \
} while (0)

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (size < 2) return 0;
	const uint8_t type = data[0];
	const int mode = ioModes[data[1] % (sizeof(ioModes) / sizeof(ioModes[0]))];
	const char *s = (const char *)data + 2;
	const mclSize n = size - 2;
	mclBn_setETHserialization((type >> 4) & 1);
	switch (type % 7) {
	case 0: { mclBnFr x; if (mclBnFr_setStr(&x, s, n, mode) == 0) ROUND_TRIP(Fr, x, mode); break; }
	case 1: { mclBnFp x; if (mclBnFp_setStr(&x, s, n, mode) == 0) ROUND_TRIP(Fp, x, mode); break; }
	case 2: { mclBnG1 x; if (mclBnG1_setStr(&x, s, n, mode) == 0) ROUND_TRIP(G1, x, mode); break; }
	case 3: { mclBnG2 x; if (mclBnG2_setStr(&x, s, n, mode) == 0) ROUND_TRIP(G2, x, mode); break; }
	case 4: { mclBnGT x; if (mclBnGT_setStr(&x, s, n, mode) == 0) ROUND_TRIP(GT, x, mode); break; }
	case 5: {
		mclBnFr x; mclBnFp y;
		mclBnFr_setLittleEndianMod(&x, s, n);
		mclBnFp_setLittleEndianMod(&y, s, n);
		break;
	}
	case 6: {
		mclBnFr x; mclBnFp y;
		mclBnFr_setBigEndianMod(&x, s, n);
		mclBnFp_setBigEndianMod(&y, s, n);
		break;
	}
	}
	return 0;
}
