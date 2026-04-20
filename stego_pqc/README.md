# PQC-Stego: Post-Quantum Cryptographic Steganography in Verilog

A complete, synthesizable RTL implementation of post-quantum image steganography,
combining **Kyber-768 KEM**, **AES-256-CTR**, and **DWT-based steganography**
in a single FPGA design.

---

## Architecture

```
┌─────────────────────────────────────────────────────────────────────┐
│                      PQC-STEGO SYSTEM                               │
│                                                                     │
│  ┌─────────────────────────────────────────────────────────────┐   │
│  │               ENCRYPT PATH (embed_mode = 1)                  │   │
│  │                                                               │   │
│  │  [message]──►[Kyber Encaps]──►SS─────────►[AES-256-CTR]     │   │
│  │                    │                            │            │   │
│  │                 [ct_kyber]            [IV]+[ciphertext]      │   │
│  │               (to header)                       │            │   │
│  │                                       ┌─────────▼────────┐  │   │
│  │  [cover image]────────────────────────►  DWT Embed       │  │   │
│  │                                       │  (HH subband)    │  │   │
│  │                                       └────────┬─────────┘  │   │
│  │                                           [stego image]     │   │
│  └─────────────────────────────────────────────────────────────┘   │
│                                                                     │
│  ┌─────────────────────────────────────────────────────────────┐   │
│  │               DECRYPT PATH (embed_mode = 0)                  │   │
│  │                                                               │   │
│  │  [ct_kyber]──►[Kyber Decaps]──►SS─────────►[AES-256-CTR]    │   │
│  │                                                    ▲         │   │
│  │                                           [IV]+[ciphertext]  │   │
│  │                                                    │         │   │
│  │  [stego image]────────────►[DWT Extract]───────────┘         │   │
│  │                            (HH subband)                      │   │
│  │                                                   [message]  │   │
│  └─────────────────────────────────────────────────────────────┘   │
└─────────────────────────────────────────────────────────────────────┘
```

---

## File Structure

```
stego_pqc/
├── rtl/
│   ├── aes/
│   │   ├── aes_sbox.v            — Forward S-Box (combinational ROM)
│   │   ├── aes_inv_sbox.v        — Inverse S-Box (for decrypt reference)
│   │   ├── aes256_key_expand.v   — AES-256 key schedule (15 round keys)
│   │   ├── aes256_block.v        — 14-round pipelined AES block cipher
│   │   └── aes256_ctr.v          — AES-256-CTR streaming engine
│   │
│   ├── kyber/
│   │   ├── kyber_ntt.v           — NTT/INTT engine (q=3329, n=256)
│   │   ├── kyber_poly.v          — Polynomial ops (add, sub, mul, compress)
│   │   ├── kyber_keygen.v        — Kyber-768 keypair generation
│   │   ├── kyber_kem.v           — Encapsulate + Decapsulate modules
│   │   └── kyber_zetas.hex       — Precomputed NTT twiddle factors
│   │
│   ├── dwt/
│   │   └── dwt_stego.v           — 2D Haar DWT steganography engine
│   │
│   └── top/
│       ├── pqc_stego_top.v       — System integration top-level
│       └── img_tile_ctrl.v       — Image tiling controller + bit stream
│
├── tb/
│   └── tb_pqc_stego.v            — System + AES unit testbench
│
├── scripts/
│   ├── gen_zetas.py              — Python script to generate kyber_zetas.hex
│   ├── vivado_synth.tcl          — Xilinx Vivado synthesis script
│   └── pqc_stego.xdc             — Timing + placement constraints
│
└── Makefile                      — Build and simulation targets
```

---

## Module Descriptions

### 1. `kyber_ntt.v` — Number Theoretic Transform
- **Parameters**: q = 3329, n = 256, k = 3 (Kyber-768)
- **Algorithm**: Cooley-Tukey butterfly with bit-reversed input order
- **Latency**: ~2048 cycles (8 layers × 128 butterflies, fully sequential)
- **Throughput**: 1 polynomial per NTT run
- **Interface**: `start` pulse → processes `poly_in[255:0]` → `poly_out[255:0]` + `done`
- **Optimization note**: Parallelize butterflies in each layer for 8× speedup

### 2. `kyber_poly.v` — Polynomial Arithmetic
- `kyber_compress` / `kyber_decompress` — fully combinational
- `kyber_poly_add` / `kyber_poly_sub` — fully combinational, mod q
- `kyber_poly_ntt_mul` — pointwise multiply in NTT domain
- `kyber_cbd2` — centered binomial distribution sampler (eta=2)

### 3. `kyber_keygen.v` — Key Generation
- Takes 32-byte random seed `d`
- Outputs: `pk_t_hat` (packed NTT(t)), `pk_rho`, `sk_s_hat`, `sk_z`
- **Note**: Replace hash functions (G, PRF) with SHA3/SHAKE core for FIPS 203

### 4. `kyber_kem.v` — KEM Encaps + Decaps
- `kyber_encaps`: pk + random message → (ct, shared_secret)
- `kyber_decaps`: sk + ct → shared_secret
- Uses shared NTT engine (multiplexed for area efficiency)

### 5. `aes256_ctr.v` — AES-256 Counter Mode
- Key expansion: 14-round Rijndael schedule for 256-bit keys
- Pipeline depth: 14 cycles per block
- Throughput: 1 block / 14 cycles after key expansion
- CTR mode: encrypt counter, XOR with data (same path for enc/dec)

### 6. `dwt_stego.v` — DWT Steganography
- **Transform**: 2D Haar wavelet on 8×8 pixel tiles
- **Subbands**: LL (low-low), LH, HL, HH (high-high)
- **Embedding**: LSBs of HH coefficients (16 bits per 8×8 tile)
- **Position selection**: LFSR-32 PRNG seeded from Kyber shared secret
- **Embed mode**: forward DWT → modify HH LSBs → inverse DWT
- **Extract mode**: forward DWT → read HH LSBs (no IDWT needed)

### 7. `pqc_stego_top.v` — System Top Level
- Orchestrates all three phases via a central FSM
- BRAM-based image interface (compatible with Xilinx Block RAM primitives)
- Handles 256-bit messages in 2 × 128-bit AES blocks

---

## Simulation

### Prerequisites
```bash
# Install Icarus Verilog
sudo apt install iverilog gtkwave

# Generate NTT twiddle factor ROM
make zetas
```

### Run Full System Simulation
```bash
make sim
```

### View Waveforms
```bash
make wave   # opens GTKWave with pqc_stego.vcd
```

### AES-Only Unit Test
```bash
make aes_sim
```

### Syntax Check (no simulation)
```bash
make check
```

---

## FPGA Synthesis

### Xilinx Vivado
```bash
# Edit scripts/vivado_synth.tcl to set your target device
vivado -mode batch -source scripts/vivado_synth.tcl
```

### Intel Quartus
```tcl
# Create project, add all RTL files from rtl/, set top = pqc_stego_top
# Run: quartus_sh --flow compile your_project.qpf
```

### Estimated Resource Utilization (Kintex-7 XC7K325T)

| Resource | Estimated | Notes |
|----------|-----------|-------|
| LUTs     | ~35,000   | AES S-box + NTT butterfly dominant |
| FFs      | ~15,000   | Pipeline registers + state |
| BRAMs    | ~12       | Image tile buffer + NTT RAM |
| DSPs     | ~24       | Modular multiply in NTT |
| Fmax     | ~120 MHz  | Critical path: NTT multiply chain |

---

## Design Notes & Known Simplifications

For a production-grade FIPS 203 (ML-KEM) implementation, replace these:

1. **Hash functions**: Replace the behavioral G() and PRF() in `kyber_keygen.v`
   and `kyber_kem.v` with a hardware SHA3-512 / SHAKE-128 / SHAKE-256 core.
   Open-source options: TinyJAMBU, ASCON, or Keccak-f[1600] from OpenTitan.

2. **NTT Barrett reduction**: Replace the `% Q` operator in `kyber_ntt.v` and
   `kyber_poly.v` with a properly pipelined Barrett or Montgomery modular
   reduction unit for timing closure above 150 MHz.

3. **Constant-time operation**: For side-channel resistance, all branches
   dependent on secret data must be replaced with constant-time equivalents
   (mux instead of if-else on secret values). The current FSM is NOT
   constant-time and is unsuitable for adversarial environments as-is.

4. **AES MixColumns inverse**: The `aes256_block.v` implements encryption only.
   CTR mode does not require AES decryption (you encrypt the counter either way),
   so this is architecturally correct. The `aes_inv_sbox.v` is provided for
   completeness if you extend to CBC/ECB decrypt.

5. **PRNG seed**: In the DWT engine, the LFSR seed comes from `shared_secret[31:0]`.
   A stronger option is SHAKE-256(shared_secret) → 32-bit seed.

---

## Security Properties

| Property | Status | Notes |
|----------|--------|-------|
| Post-quantum KEM | ✓ | Kyber-768 (NIST Level 3, 128-bit PQ security) |
| Forward secrecy | ✓ | Fresh Kyber keypair per session |
| Authenticated enc | ✗ | Add HMAC-SHA3 over (ct_kyber \|\| stego_image) |
| Side-channel safe | ✗ | Constant-time not implemented |
| FIPS 203 compliant | Partial | Hash functions are placeholders |

---

## Data Format

```
Transmitted alongside stego image:
┌──────────────────────────────────────────────────┐
│  Header (1224 bytes)                             │
│  ├─ Kyber ciphertext ct  [1088 bytes]            │
│  ├─ AES IV               [  16 bytes]            │
│  └─ Magic + version      [  20 bytes]            │
└──────────────────────────────────────────────────┘

Stego image:  cover image with AES blob embedded in HH subbands
              Capacity: 16 bits per 8×8 tile
              256-bit message needs: 16 tiles minimum (128×8 pixels)
```

---

## License

This RTL implementation is provided for educational and research purposes.
Kyber/ML-KEM is a NIST standard (FIPS 203). AES is FIPS 197.
