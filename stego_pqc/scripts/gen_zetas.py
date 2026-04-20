#!/usr/bin/env python3
"""
Generate Kyber-768 NTT twiddle factors (zetas) and write kyber_zetas.hex
zeta[i] = 17^bitrev7(i) mod 3329    (7-bit bit-reversal for n=128 groups)
"""

Q = 3329

def bitrev(x, bits=7):
    r = 0
    for _ in range(bits):
        r = (r << 1) | (x & 1)
        x >>= 1
    return r

def pow_mod(base, exp, mod):
    result = 1
    base %= mod
    while exp > 0:
        if exp & 1:
            result = result * base % mod
        base = base * base % mod
        exp >>= 1
    return result

zetas = []
for i in range(128):
    z = pow_mod(17, bitrev(i, 7), Q)
    zetas.append(z)

# Pad to 256 entries for the ROM (second half = inverse zetas)
inv_zetas = []
for i in range(128):
    z = pow_mod(17, (Q - 1 - bitrev(i, 7)) % (Q - 1), Q)
    inv_zetas.append(z)

all_zetas = zetas + inv_zetas

with open("kyber_zetas.hex", "w") as f:
    for z in all_zetas:
        f.write(f"{z:03x}\n")

print(f"Generated {len(all_zetas)} zeta entries")
print(f"First 8 zetas: {zetas[:8]}")
print(f"zeta[0] = 17^1 mod 3329 = {pow_mod(17,1,Q)}")
