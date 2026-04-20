# =============================================================================
# Xilinx Design Constraints — PQC-Stego
# Target: Kintex-7 XC7K325T
# =============================================================================

# ── Clock ─────────────────────────────────────────────────────────────────────
# 100 MHz system clock (10 ns period)
create_clock -period 10.000 -name sys_clk [get_ports clk]
set_input_jitter [get_clocks sys_clk] 0.050

# ── I/O timing (adjust to your board) ────────────────────────────────────────
set_input_delay  -clock sys_clk -max 2.0 [all_inputs]
set_input_delay  -clock sys_clk -min 0.5 [all_inputs]
set_output_delay -clock sys_clk -max 2.0 [all_outputs]
set_output_delay -clock sys_clk -min 0.0 [all_outputs]

# ── False paths ───────────────────────────────────────────────────────────────
# ROM initialization paths are static
set_false_path -from [get_cells -hierarchical -filter {NAME =~ *RCON*}]
set_false_path -from [get_cells -hierarchical -filter {NAME =~ *zeta*}]

# ── Multicycle paths (AES key expansion runs over multiple cycles) ─────────
set_multicycle_path -setup 2 -from [get_cells -hier -filter {NAME =~ *kexp*}]
set_multicycle_path -hold  1 -from [get_cells -hier -filter {NAME =~ *kexp*}]

# ── Placement hints ───────────────────────────────────────────────────────────
# Keep AES datapath close together for timing
create_pblock pblock_aes
add_cells_to_pblock pblock_aes [get_cells -hierarchical -filter {NAME =~ *aes*}]
resize_pblock pblock_aes -add SLICE_X0Y0:SLICE_X49Y99

# Keep Kyber NTT close to DSP columns
create_pblock pblock_kyber
add_cells_to_pblock pblock_kyber [get_cells -hierarchical -filter {NAME =~ *kyber*}]
resize_pblock pblock_kyber -add SLICE_X50Y0:SLICE_X99Y149
resize_pblock pblock_kyber -add DSP48_X0Y0:DSP48_X3Y59
