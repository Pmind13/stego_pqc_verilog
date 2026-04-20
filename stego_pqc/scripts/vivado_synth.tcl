# =============================================================================
# Vivado Synthesis Script — PQC-Stego
# Target: Xilinx Kintex-7 XC7K325T (or change to your device)
# Run: vivado -mode batch -source scripts/vivado_synth.tcl
# =============================================================================

set PROJECT_NAME "pqc_stego"
set DEVICE       "xc7k325tffg900-2"   ;# Kintex-7
set TOP_MODULE   "pqc_stego_top"

# Create project
create_project $PROJECT_NAME ./vivado_proj -part $DEVICE -force

# Add RTL sources
add_files [glob rtl/aes/*.v]
add_files [glob rtl/kyber/*.v]
add_files [glob rtl/dwt/*.v]
add_files [glob rtl/top/*.v]

# Add ROM initialization file
add_files rtl/kyber/kyber_zetas.hex

# Set top module
set_property top $TOP_MODULE [current_fileset]

# Set synthesis options
set_property strategy "Vivado Synthesis Defaults" [get_runs synth_1]
set_property STEPS.SYNTH_DESIGN.ARGS.DIRECTIVE "PerformanceOptimized" [get_runs synth_1]

# Additional synthesis options for crypto designs
set_property STEPS.SYNTH_DESIGN.ARGS.MAX_BRAM    50   [get_runs synth_1]
set_property STEPS.SYNTH_DESIGN.ARGS.MAX_DSP     100  [get_runs synth_1]
set_property STEPS.SYNTH_DESIGN.ARGS.FLATTEN_HIERARCHY "rebuilt" [get_runs synth_1]

# Constraints file (clock + I/O)
set_property target_constrs_file scripts/pqc_stego.xdc [current_fileset [get_filesets constrs_1]]

# Run synthesis
launch_runs synth_1 -jobs 4
wait_on_run synth_1

# Check synthesis status
set synth_status [get_property STATUS [get_runs synth_1]]
puts "Synthesis status: $synth_status"

if {[get_property PROGRESS [get_runs synth_1]] == "100%"} {
    puts "SUCCESS: Synthesis complete"
    # Report utilization
    open_run synth_1
    report_utilization -file vivado_proj/utilization_synth.rpt
    report_timing_summary -file vivado_proj/timing_synth.rpt
    report_clock_interaction -file vivado_proj/clock_interaction.rpt
    puts "\nResource utilization report: vivado_proj/utilization_synth.rpt"
} else {
    puts "ERROR: Synthesis failed!"
    exit 1
}

# Optional: Run implementation
# launch_runs impl_1 -jobs 4
# wait_on_run impl_1
