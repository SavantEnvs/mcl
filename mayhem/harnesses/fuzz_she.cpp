// Fuzz the somewhat-homomorphic-encryption C API (include/mcl/she.h) on
// BLS12-381: ciphertext / public key / ZKP deserializers, ZKP verifiers,
// homomorphic add/mul/neg/convert and isZero with a fixed secret key.
//
// The DLP lookup-table loaders (sheLoadTableFor{G1,G2,GT}DLP) are deliberately not fuzzed: they
// replace process-global decryption tables (state that would carry from one input to the next),
// and the tables are a cache the application precomputes itself (sheMakeTable/sheSaveTable*),
// not data received from a peer. Nothing here mutates global library state per input.
//
// Initialisation cost: sheInit() precomputes window-method tables for G1, G2 and GT (used by
// the ZKP verifiers). With upstream's default window (MCLSHE_WIN_SIZE=10) that took ~11 s per
// process start in this sanitized portable build (~29 s under libFuzzer), so Mayhem barely ran
// the target. build.sh compiles src/she_c384_256.cpp for the fuzzers with -DMCLSHE_WIN_SIZE=4,
// an upstream knob (its wasm build uses 8) that only changes speed, not results. The fixed key's
// ZkpDecGT auxiliary data is precomputed here once instead of per input.
//
// Seeds in mayhem/she/testsuite are valid encodings made with the same fixed key below
// (selector byte, optional public key, ciphertexts, ZKP, plaintext byte), so verifiers
// start from accepting inputs.
#include <mcl/she.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static sheSecretKey sec;
static shePublicKey fixedPub;
static sheAuxiliaryForZkpDecGT fixedAux;

extern "C" int LLVMFuzzerInitialize(int *, char ***)
{
	if (sheInit(MCL_BLS12_381, MCLBN_COMPILED_TIME_VAR) != 0) abort();
	// fixed, deterministic secret key (two small Fr values, little endian)
	uint8_t buf[64] = {0};
	buf[0] = 0x35; buf[1] = 0x12; buf[32] = 0x77; buf[33] = 0x09;
	if (sheSecretKeyDeserialize(&sec, buf, sizeof(buf)) == 0) abort();
	sheGetPublicKey(&fixedPub, &sec);
	sheGetAuxiliaryForZkpDecGT(&fixedAux, &fixedPub);
	return 0;
}

struct Reader {
	const uint8_t *p; size_t n;
	uint8_t u8() { if (n == 0) return 0; n--; return *p++; }
	void skip(size_t k) { if (k > n) k = n; p += k; n -= k; }
};

#define DES(fn, obj) do { mclSize r_ = fn(&obj, r.p, r.n); if (r_ == 0) return 0; r.skip(r_); } while (0)

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	Reader r = { data, size };
	const uint8_t sel = r.u8();
	shePublicKey pubIn;
	const shePublicKey *pub = &fixedPub;
	if (sel & 0x80) { DES(shePublicKeyDeserialize, pubIn); pub = &pubIn; }
	sheCipherTextG1 c1, d1;
	sheCipherTextG2 c2, d2;
	sheCipherTextGT ct, dt;
	switch (sel % 8) {
	case 0: {
		sheZkpBin zkp;
		DES(sheCipherTextG1Deserialize, c1);
		DES(sheZkpBinDeserialize, zkp);
		sheVerifyZkpBinG1(pub, &c1, &zkp);
		break;
	}
	case 1: {
		sheZkpBin zkp;
		DES(sheCipherTextG2Deserialize, c2);
		DES(sheZkpBinDeserialize, zkp);
		sheVerifyZkpBinG2(pub, &c2, &zkp);
		break;
	}
	case 2: {
		sheZkpEq zkp;
		DES(sheCipherTextG1Deserialize, c1);
		DES(sheCipherTextG2Deserialize, c2);
		DES(sheZkpEqDeserialize, zkp);
		sheVerifyZkpEq(pub, &c1, &c2, &zkp);
		break;
	}
	case 3: {
		sheZkpBinEq zkp;
		DES(sheCipherTextG1Deserialize, c1);
		DES(sheCipherTextG2Deserialize, c2);
		DES(sheZkpBinEqDeserialize, zkp);
		sheVerifyZkpBinEq(pub, &c1, &c2, &zkp);
		break;
	}
	case 4: {
		sheZkpDec zkp;
		DES(sheCipherTextG1Deserialize, c1);
		DES(sheZkpDecDeserialize, zkp);
		mclInt m = (int8_t)r.u8();
		sheVerifyZkpDecG1(pub, &c1, m, &zkp);
		break;
	}
	case 5: {
		sheZkpDecGT zkp;
		sheAuxiliaryForZkpDecGT aux;
		const sheAuxiliaryForZkpDecGT *paux = &fixedAux;
		DES(sheCipherTextGTDeserialize, ct);
		DES(sheZkpDecGTDeserialize, zkp);
		if (pub != &fixedPub) { sheGetAuxiliaryForZkpDecGT(&aux, pub); paux = &aux; }
		mclInt m = (int8_t)r.u8();
		sheVerifyZkpDecGT(paux, &ct, m, &zkp);
		break;
	}
	case 6: {
		DES(sheCipherTextG1Deserialize, c1);
		DES(sheCipherTextG2Deserialize, c2);
		sheAddG1(&d1, &c1, &c1);
		sheNegG2(&d2, &c2);
		sheMul(&ct, &d1, &d2);
		sheIsZeroG1(&sec, &d1);
		sheIsZeroG2(&sec, &d2);
		sheIsZeroGT(&sec, &ct);
		sheConvertG1(&dt, pub, &c1);
		break;
	}
	case 7: {
		DES(sheCipherTextGTDeserialize, ct);
		sheAddGT(&dt, &ct, &ct);
		sheNegGT(&dt, &dt);
		sheIsZeroGT(&sec, &dt);
		break;
	}
	}
	return 0;
}
