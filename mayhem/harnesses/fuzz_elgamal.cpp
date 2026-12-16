// Fuzz mcl::ElgamalT (include/mcl/elgamal.hpp) over secp256k1: the C++ stream
// loaders of CipherText, Zkp and PublicKey via setStr with a fuzzed io mode,
// ZKP verification against a fixed public key and against a parsed one, and
// ciphertext addition / re-serialization.
#include <mcl/g1_def.hpp>
#include <mcl/ecparam.hpp>
#include <mcl/elgamal.hpp>
#include <stdint.h>
#include <stdlib.h>
#include <string>

using namespace mcl;
typedef ElgamalEc Elgamal;

static Elgamal::PublicKey *fixedPub;

extern "C" int LLVMFuzzerInitialize(int *, char ***)
{
	G1 P;
	mcl::initCurve<G1>(mcl::ecparam::secp256k1.curveType, &P);
	G1 H;
	G1::mul(H, P, 0x123456789abcdefULL); // fixed, deterministic key
	fixedPub = new Elgamal::PublicKey();
	fixedPub->init(Fr::getBitSize(), P, H);
	return 0;
}

static const int ioModes[] = { 10, 16, mcl::IoSerialize, mcl::IoSerializeHexStr, mcl::IoEcProj | 16, mcl::IoEcAffine | 10 };

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (size < 1) return 0;
	const uint8_t sel = data[0];
	const int mode = ioModes[(sel >> 2) % (sizeof(ioModes) / sizeof(ioModes[0]))];
	std::string in((const char *)data + 1, size - 1);
	try {
		switch (sel & 3) {
		case 0: {
			Elgamal::CipherText c;
			c.setStr(in, mode);
			Elgamal::CipherText d = c;
			d.add(c);
			(void)d.getStr(mode);
			break;
		}
		case 1: {
			// ciphertext and zkp separated by '|'
			size_t bar = in.find('|');
			if (bar == std::string::npos) return 0;
			Elgamal::CipherText c;
			Elgamal::Zkp zkp;
			c.setStr(in.substr(0, bar), mode);
			zkp.setStr(in.substr(bar + 1), mode);
			fixedPub->verify(c, zkp);
			break;
		}
		case 2: {
			// public key, ciphertext and zkp separated by '|'
			size_t b1 = in.find('|');
			if (b1 == std::string::npos) return 0;
			size_t b2 = in.find('|', b1 + 1);
			if (b2 == std::string::npos) return 0;
			Elgamal::PublicKey pub;
			pub.setStr(in.substr(0, b1), mode);
			Elgamal::CipherText c;
			Elgamal::Zkp zkp;
			c.setStr(in.substr(b1 + 1, b2 - b1 - 1), mode);
			zkp.setStr(in.substr(b2 + 1), mode);
			pub.verify(c, zkp);
			pub.add(c, 3);
			break;
		}
		case 3: {
			Elgamal::PrivateKey prv;
			prv.setStr(in, mode);
			(void)prv.getStr(mode);
			break;
		}
		}
	} catch (cybozu::Exception&) {
	} catch (std::exception&) {
	}
	return 0;
}
