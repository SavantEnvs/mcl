// Fuzz mcl's big-integer class mcl::Vint (include/mcl/vint.hpp): parsing of
// decimal/hex/binary text, add/sub/mul/divMod/gcd/powMod (isPrime is left out: it draws random bases) with
// algebraic identity checks, and mcl::FpT::init with a caller-supplied modulus
// string followed by Fp text parsing and arithmetic.
// Input: [base selector][text of a] '\n' [text of b] '\n' [text of m] ...
#include <mcl/vint.hpp>
#include <mcl/fp.hpp>
#include <stdint.h>
#include <stdlib.h>
#include <string>


typedef mcl::FpT<99, 384> Fp; // own tag: independent of the library's global Fp

static bool parse(mcl::Vint& x, const std::string& s, int base)
{
	bool b;
	x.setStr(&b, s.c_str(), base);
	return b;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (size < 1) return 0;
	static const int bases[] = { 0, 10, 16, 2 };
	const uint8_t sel = data[0];
	const int base = bases[sel & 3];
	std::string in((const char *)data + 1, size - 1);
	std::string part[3];
	size_t pos = 0;
	for (int i = 0; i < 3; i++) {
		size_t e = in.find('\n', pos);
		if (e == std::string::npos) { part[i] = in.substr(pos); pos = in.size(); }
		else { part[i] = in.substr(pos, e - pos); pos = e + 1; }
		if (part[i].size() > 400) return 0; // keep operands within a few thousand bits
	}
	mcl::Vint a, b, m;
	if (!parse(a, part[0], base)) return 0;
	if (!parse(b, part[1], base)) b = 7;
	if (!parse(m, part[2], base)) m = 0;
	// Vint is a fixed-capacity integer: N = 2 * (MCL_FP_BIT / 64) units (vint.hpp), sized so the
	// product of two MCL_FP_BIT-bit values fits. Operands larger than MCL_FP_BIT bits are outside
	// that contract (mul asserts n <= N), so they are rejected.
	const size_t maxBit = MCL_FP_BIT;
	if (a.getBitSize() > maxBit || b.getBitSize() > maxBit || m.getBitSize() > maxBit) return -1;
	try {
		mcl::Vint s = a + b;
		if (s - b != a) abort();
		mcl::Vint p = a * b;
		if (!b.isZero()) {
			mcl::Vint q, r;
			mcl::Vint::divMod(&q, r, p, b);
			if (q * b + r != p) abort();
			mcl::Vint g;
			mcl::Vint::gcd(g, a, b);
			if (!g.isZero() && (a % g != 0 || b % g != 0)) abort();
		}
		if (m > 1) {
			mcl::Vint z, x;
			// powMod leaves an exponent-1 result unreduced, so the base is reduced first
			mcl::Vint::mod(x, a < 0 ? -a : a, m);
			mcl::Vint::powMod(z, x, b < 0 ? -b : b, m);
			if (z >= m) abort();
		}
		std::string out = a.getStr(base == 0 ? 10 : base);
		mcl::Vint a2;
		if (!parse(a2, out, base == 0 ? 10 : base) || a2 != a) abort();
		if (sel & 8) {
			// Fp setup from a caller-supplied modulus
			bool ok;
			Fp::init(&ok, part[2].c_str(), mcl::fp::FP_AUTO);
			if (ok) {
				Fp x, y;
				x.setStr(&ok, part[0].c_str(), base);
				if (ok) {
					y = x * x;
					Fp z;
					if (Fp::squareRoot(z, y) && z * z != y) abort();
					if (!x.isZero()) { Fp::inv(z, x); if (z * x != 1) abort(); }
				}
			}
		}
	} catch (cybozu::Exception&) {
	}
	return 0;
}
