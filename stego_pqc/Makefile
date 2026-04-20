# =============================================================================
# PQC-Stego Verilog Project Makefile
# Simulator: Icarus Verilog (iverilog)
# Synthesis target: Xilinx Vivado or Intel Quartus
# =============================================================================

# Tool configuration
IVERILOG  = iverilog
VVP       = vvp
GTKWAVE   = gtkwave

# Source directories
RTL_DIRS  = rtl/aes rtl/kyber rtl/dwt rtl/top

# All RTL source files (order matters for dependency)
RTL_SRCS  = rtl/aes/aes_sbox.v          \
             rtl/aes/aes256_key_expand.v  \
             rtl/aes/aes256_block.v       \
             rtl/aes/aes256_ctr.v         \
             rtl/kyber/kyber_ntt.v         \
             rtl/kyber/kyber_poly.v        \
             rtl/kyber/kyber_kem.v         \
             rtl/dwt/dwt_stego.v           \
             rtl/top/pqc_stego_top.v

TB_SRCS   = tb/tb_pqc_stego.v

SIM_OUT   = sim/pqc_stego
VCD_OUT   = sim/pqc_stego.vcd

.PHONY: all sim wave clean help aes_sim kyber_sim dwt_sim check

all: sim

# Create output dirs
$(SIM_OUT): $(RTL_SRCS) $(TB_SRCS) | sim
	$(IVERILOG) -g2012 -Wall \
		-I rtl/aes -I rtl/kyber -I rtl/dwt -I rtl/top \
		-o $(SIM_OUT) \
		$(RTL_SRCS) $(TB_SRCS)

sim: $(SIM_OUT)
	$(VVP) $(SIM_OUT) 2>&1 | tee sim/sim_log.txt

sim/pqc_stego.vcd: sim

# Open waveform
wave: sim/pqc_stego.vcd
	$(GTKWAVE) sim/pqc_stego.vcd &

# AES unit sim only
aes_sim:
	$(IVERILOG) -g2012 \
		rtl/aes/aes_sbox.v rtl/aes/aes256_key_expand.v \
		rtl/aes/aes256_block.v rtl/aes/aes256_ctr.v \
		tb/tb_pqc_stego.v -o sim/aes_sim -D AES_TB_ONLY
	$(VVP) sim/aes_sim

# Create sim dir
sim:
	mkdir -p sim

# Generate Kyber zeta table (needs Python3)
zetas: scripts/gen_zetas.py
	cd rtl/kyber && python3 ../../scripts/gen_zetas.py

# Check syntax only (no simulation)
check:
	$(IVERILOG) -g2012 -Wall -tnull \
		-I rtl/aes -I rtl/kyber -I rtl/dwt -I rtl/top \
		$(RTL_SRCS)
	@echo "Syntax check passed!"

clean:
	rm -rf sim/

# =============================================================================
# Synthesis instructions
# =============================================================================
# Xilinx Vivado (batch mode):
#   vivado -mode batch -source scripts/vivado_synth.tcl
#
# Intel Quartus:
#   quartus_sh --flow compile pqc_stego_quartus.qpf
#
# Target FPGA suggestions:
#   Xilinx Artix-7 XC7A200T   (mid-range, good DSP blocks for NTT multiply)
#   Xilinx Kintex-7 XC7K325T  (high performance, fits full Kyber-768)
#   Intel Cyclone V 5CSXFC6D6  (Altera equivalent)
#
# Resource estimates (Kyber-768 + AES-256 + DWT):
#   LUTs:   ~35,000  (mainly NTT butterfly and AES S-Box)
#   FFs:    ~15,000
#   BRAMs:  ~12      (NTT RAM, image buffer, round key storage)
#   DSPs:   ~24      (modular multiplication in NTT)
#   Freq:   ~120 MHz (Artix-7), ~200 MHz (Kintex-7)
# =============================================================================

help:
	@echo "Targets:"
	@echo "  make sim      - Compile and simulate full system"
	@echo "  make wave     - Open waveform in GTKWave"
	@echo "  make aes_sim  - AES-256-CTR unit test"
	@echo "  make zetas    - Generate Kyber NTT twiddle factors"
	@echo "  make check    - Syntax check only (no simulation)"
	@echo "  make clean    - Remove build artifacts"
