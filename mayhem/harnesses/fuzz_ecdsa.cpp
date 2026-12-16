// Fuzz the secp256k1 ECDSA C API (include/mcl/ecdsa.h): public key, signature
// and secret key deserialization in both serialize modes, signature
// normalization, verification and precomputed verification.
#include <mcl/ecdsa.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static ecdsaPrecomputedPublicKey *ppub;

extern "C" int LLVMFuzzerInitialize(int *, char ***)
{
	if (ecdsaInit() != 0) abort();
	ppub = ecdsaPrecomputedPublicKeyCreate();
	if (ppub == NULL) abort();
	return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (size < 3) return 0;
	const uint8_t sel = data[0];
	size_t pubLen = data[1];
	size_t sigLen = data[2];
	data += 3; size -= 3;
	if (pubLen > size) pubLen = size;
	const uint8_t *pubBuf = data;
	data += pubLen; size -= pubLen;
	if (sigLen > size) sigLen = size;
	const uint8_t *sigBuf = data;
	data += sigLen; size -= sigLen;
	// process-global: set on every input
	ecdsaSetSerializeMode(sel & 1);
	if (sel & 2) {
		ecdsaSecretKey sec;
		ecdsaSecretKeyDeserialize(&sec, pubBuf, pubLen);
	}
	ecdsaPublicKey pub;
	ecdsaSignature sig;
	if (ecdsaPublicKeyDeserialize(&pub, pubBuf, pubLen) == 0) return 0;
	uint8_t out[256];
	ecdsaPublicKeySerialize(out, sizeof(out), &pub);
	ecdsaPublicKeySerializeCompressed(out, sizeof(out), &pub);
	if (ecdsaSignatureDeserialize(&sig, sigBuf, sigLen) == 0) return 0;
	ecdsaSignatureSerialize(out, sizeof(out), &sig);
	if (sel & 4) ecdsaNormalizeSignature(&sig);
	int ok1 = ecdsaVerify(&sig, &pub, data, size);
	if (sel & 8) {
		if (ecdsaPrecomputedPublicKeyInit(ppub, &pub) == 0) {
			int ok2 = ecdsaVerifyPrecomputed(&sig, ppub, data, size);
			if (ok1 != ok2) abort(); // both verifiers must agree
		}
	}
	return 0;
}
