// Fuzz the binary deserializers of the BLS12-381 C API (mclBn*_deserialize):
// Fr/Fp/Fp2/G1/G2/GT, with ETH serialization and order verification driven
// from the first byte. A successfully parsed value is re-serialized and must
// round-trip; G1/G2 values also go through isValid/add/dbl/normalize.
#include <mcl/bn_c384_256.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

extern "C" int LLVMFuzzerInitialize(int *, char ***)
{
	if (mclBn_init(MCL_BLS12_381, MCLBN_COMPILED_TIME_VAR) != 0) abort();
	return 0;
}

template<class T>
static void roundTrip(const T *x, mclSize (*ser)(void *, mclSize, const T *),
	mclSize (*des)(T *, const void *, mclSize), const uint8_t *in, mclSize n)
{
	uint8_t buf[1024];
	mclSize m = ser(buf, sizeof(buf), x);
	if (m == 0) abort(); // a value that deserialized must serialize
	T y;
	if (des(&y, buf, m) != m) abort();
	if (memcmp(&y, x, sizeof(T)) != 0) {
		// representations may differ (e.g. projective), compare serialized form
		uint8_t buf2[1024];
		mclSize m2 = ser(buf2, sizeof(buf2), &y);
		if (m2 != m || memcmp(buf, buf2, m) != 0) abort();
	}
	(void)in; (void)n;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (size < 1) return 0;
	const uint8_t sel = data[0];
	const uint8_t *p = data + 1;
	const mclSize n = size - 1;
	// process-global toggles: set on every input so each run depends only on its input
	mclBn_setETHserialization((sel >> 3) & 1);
	mclBn_verifyOrderG1((sel >> 4) & 1);
	mclBn_verifyOrderG2((sel >> 4) & 1);
	switch (sel % 6) {
	case 0: {
		mclBnFr x;
		if (mclBnFr_deserialize(&x, p, n) == 0) return 0;
		mclBnFr_isValid(&x);
		roundTrip(&x, mclBnFr_serialize, mclBnFr_deserialize, p, n);
		break;
	}
	case 1: {
		mclBnFp x;
		if (mclBnFp_deserialize(&x, p, n) == 0) return 0;
		mclBnFp_isValid(&x);
		roundTrip(&x, mclBnFp_serialize, mclBnFp_deserialize, p, n);
		break;
	}
	case 2: {
		mclBnFp2 x;
		if (mclBnFp2_deserialize(&x, p, n) == 0) return 0;
		roundTrip(&x, mclBnFp2_serialize, mclBnFp2_deserialize, p, n);
		break;
	}
	case 3: {
		mclBnG1 x, y, z;
		if (mclBnG1_deserialize(&x, p, n) == 0) return 0;
		mclBnG1_isValid(&x);
		mclBnG1_isValidOrder(&x);
		roundTrip(&x, mclBnG1_serialize, mclBnG1_deserialize, p, n);
		mclBnG1_dbl(&y, &x);
		mclBnG1_add(&z, &y, &x);
		mclBnG1_normalize(&z, &z);
		break;
	}
	case 4: {
		mclBnG2 x, y, z;
		if (mclBnG2_deserialize(&x, p, n) == 0) return 0;
		mclBnG2_isValid(&x);
		mclBnG2_isValidOrder(&x);
		roundTrip(&x, mclBnG2_serialize, mclBnG2_deserialize, p, n);
		mclBnG2_dbl(&y, &x);
		mclBnG2_add(&z, &y, &x);
		mclBnG2_normalize(&z, &z);
		break;
	}
	case 5: {
		mclBnGT x;
		if (mclBnGT_deserialize(&x, p, n) == 0) return 0;
		mclBnGT_isValid(&x);
		roundTrip(&x, mclBnGT_serialize, mclBnGT_deserialize, p, n);
		break;
	}
	}
	return 0;
}
