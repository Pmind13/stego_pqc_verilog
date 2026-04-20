// =============================================================================
// DWT Steganography Engine
// Implements 2D Haar Discrete Wavelet Transform on image tiles
// Embeds/extracts AES-encrypted bits into/from the HH (High-High) subband
//
// Image: 8-bit grayscale pixels, processed in 8×8 tiles
// DWT output: LL, LH, HL, HH subbands (4×4 each for one level)
// Embedding: LSB replacement in HH coefficients using PRNG-selected positions
//
// Data flow (embed):
//   pixel_in[8×8] → forward_dwt → embed_bits → inverse_dwt → pixel_out[8×8]
//
// Data flow (extract):
//   pixel_in[8×8] → forward_dwt → read_hh_lsb → message_bits_out
// =============================================================================
module dwt_stego (
    input  wire        clk,
    input  wire        rst_n,
    input  wire        start,
    input  wire        mode,          // 0=embed, 1=extract

    // 8×8 pixel tile input (64 bytes)
    input  wire [7:0]  pixel_in  [0:63],

    // Secret bits to embed (or extracted bits)
    input  wire [63:0] embed_bits,    // bits to embed (up to 64 per tile in HH)
    input  wire [5:0]  embed_count,   // how many bits to embed this tile

    // PRNG seed (derived from Kyber shared secret)
    input  wire [31:0] prng_seed,

    // Outputs
    output reg  [7:0]  pixel_out [0:63],
    output reg  [63:0] extract_bits,
    output reg  [5:0]  extract_count,
    output reg         done
);

    // ── Pixel buffer ─────────────────────────────────────────────────────────
    reg signed [8:0] tile    [0:63];   // 9-bit for intermediate DWT
    reg signed [9:0] row_buf [0:63];   // after row DWT
    reg signed [10:0] LL[0:15], LH[0:15], HL[0:15], HH[0:15]; // 4×4 subbands

    // ── PRNG (LFSR-32) for position selection ─────────────────────────────────
    reg [31:0] lfsr;
    wire [31:0] lfsr_next = {lfsr[30:0], lfsr[31]^lfsr[21]^lfsr[1]^lfsr[0]};

    // ── Haar 1D DWT on 8 samples → 4 Low + 4 High ────────────────────────────
    // low[i]  = (s[2i] + s[2i+1]) >> 1
    // high[i] = (s[2i] - s[2i+1])
    task dwt_row8;
        input  signed [8:0]  s0,s1,s2,s3,s4,s5,s6,s7;
        output signed [9:0]  l0,l1,l2,l3;
        output signed [9:0]  h0,h1,h2,h3;
        begin
            l0 = (s0 + s1); h0 = (s0 - s1);  // keep full precision (no >>1)
            l1 = (s2 + s3); h1 = (s2 - s3);
            l2 = (s4 + s5); h2 = (s4 - s5);
            l3 = (s6 + s7); h3 = (s6 - s7);
        end
    endtask

    // ── FSM ──────────────────────────────────────────────────────────────────
    localparam S_IDLE    = 4'd0,
               S_LOAD    = 4'd1,
               S_ROWDWT  = 4'd2,
               S_COLDWT  = 4'd3,
               S_EMBED   = 4'd4,
               S_EXTRACT = 4'd5,
               S_ROWIDWT = 4'd6,
               S_COLIDWT = 4'd7,
               S_STORE   = 4'd8,
               S_DONE    = 4'd9;

    reg [3:0] state;
    reg [2:0] row, col;
    reg [5:0] bit_idx;

    // Temporary row DWT storage
    reg signed [9:0] row_lo [0:7][0:3];  // row low-pass for each row
    reg signed [9:0] row_hi [0:7][0:3];  // row high-pass for each row

    integer i, j;

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            state <= S_IDLE;
            done  <= 0;
            lfsr  <= 32'hDEADBEEF;
        end else begin
            case (state)
                // ── Idle ─────────────────────────────────────────────────────
                S_IDLE: begin
                    done <= 0;
                    if (start) begin
                        for (i=0;i<64;i=i+1) tile[i] <= {1'b0, pixel_in[i]};
                        lfsr    <= prng_seed;
                        bit_idx <= 0;
                        row     <= 0;
                        state   <= S_ROWDWT;
                    end
                end

                // ── Row-wise DWT (8 rows × 8 pixels → 4 low + 4 high) ────────
                S_ROWDWT: begin
                    // Process row `row`
                    reg signed [9:0] l0,l1,l2,l3,h0,h1,h2,h3;
                    dwt_row8(tile[8*row+0], tile[8*row+1], tile[8*row+2], tile[8*row+3],
                             tile[8*row+4], tile[8*row+5], tile[8*row+6], tile[8*row+7],
                             l0,l1,l2,l3, h0,h1,h2,h3);
                    row_lo[row][0]<=l0; row_lo[row][1]<=l1;
                    row_lo[row][2]<=l2; row_lo[row][3]<=l3;
                    row_hi[row][0]<=h0; row_hi[row][1]<=h1;
                    row_hi[row][2]<=h2; row_hi[row][3]<=h3;

                    if (row == 7) begin row <= 0; state <= S_COLDWT; end
                    else          row <= row + 1;
                end

                // ── Column-wise DWT (4 columns of 8 rows → subbands) ─────────
                // For col j:
                //   LL[row][col], LH[row][col] from row_lo column j (8→4)
                //   HL[row][col], HH[row][col] from row_hi column j (8→4)
                S_COLDWT: begin
                    for (j = 0; j < 4; j = j + 1) begin
                        // Low subcolumn (from row_lo)
                        LL[0*4+j] <= (row_lo[0][j] + row_lo[1][j]);
                        LH[0*4+j] <= (row_lo[0][j] - row_lo[1][j]);
                        LL[1*4+j] <= (row_lo[2][j] + row_lo[3][j]);
                        LH[1*4+j] <= (row_lo[2][j] - row_lo[3][j]);
                        LL[2*4+j] <= (row_lo[4][j] + row_lo[5][j]);
                        LH[2*4+j] <= (row_lo[4][j] - row_lo[5][j]);
                        LL[3*4+j] <= (row_lo[6][j] + row_lo[7][j]);
                        LH[3*4+j] <= (row_lo[6][j] - row_lo[7][j]);
                        // High subcolumn (from row_hi)
                        HL[0*4+j] <= (row_hi[0][j] + row_hi[1][j]);
                        HH[0*4+j] <= (row_hi[0][j] - row_hi[1][j]);
                        HL[1*4+j] <= (row_hi[2][j] + row_hi[3][j]);
                        HH[1*4+j] <= (row_hi[2][j] - row_hi[3][j]);
                        HL[2*4+j] <= (row_hi[4][j] + row_hi[5][j]);
                        HH[2*4+j] <= (row_hi[4][j] - row_hi[5][j]);
                        HL[3*4+j] <= (row_hi[6][j] + row_hi[7][j]);
                        HH[3*4+j] <= (row_hi[6][j] - row_hi[7][j]);
                    end
                    state <= mode ? S_EXTRACT : S_EMBED;
                end

                // ── Embed: replace LSB of selected HH coefficients ────────────
                S_EMBED: begin
                    if (bit_idx < embed_count && bit_idx < 16) begin
                        // Use PRNG to pick which HH coefficient to modify
                        reg [3:0] hh_idx;
                        hh_idx   = lfsr_next[3:0];
                        lfsr     <= lfsr_next;
                        // Replace LSB of HH[hh_idx] with embed_bits[bit_idx]
                        HH[hh_idx][0] <= embed_bits[bit_idx];
                        bit_idx  <= bit_idx + 1;
                    end else begin
                        state <= S_ROWIDWT;
                        row   <= 0;
                    end
                end

                // ── Extract: read LSBs from HH coefficients ───────────────────
                S_EXTRACT: begin
                    extract_bits  <= 64'b0;
                    extract_count <= 0;
                    for (i = 0; i < 16; i = i + 1) begin
                        reg [3:0] hh_idx;
                        hh_idx = lfsr_next[3:0];
                        lfsr   <= lfsr_next;
                        extract_bits[i]  <= HH[hh_idx][0];
                    end
                    extract_count <= 16;
                    state <= S_DONE;  // Extract doesn't need IDWT
                end

                // ── Inverse DWT: row-wise IDWT ────────────────────────────────
                // IDWT: s[2i] = (L[i] + H[i]) >> 1
                //        s[2i+1] = (L[i] - H[i]) >> 1
                S_ROWIDWT: begin
                    // Reconstruct 8-sample rows from LL/LH (low) and HL/HH (high)
                    for (j = 0; j < 4; j = j + 1) begin
                        // Rebuild row_lo from LL and LH
                        row_lo[2*0  ][j] <= (LL[0*4+j] + LH[0*4+j]) >>> 1;
                        row_lo[2*0+1][j] <= (LL[0*4+j] - LH[0*4+j]) >>> 1;
                        row_lo[2*1  ][j] <= (LL[1*4+j] + LH[1*4+j]) >>> 1;
                        row_lo[2*1+1][j] <= (LL[1*4+j] - LH[1*4+j]) >>> 1;
                        row_lo[2*2  ][j] <= (LL[2*4+j] + LH[2*4+j]) >>> 1;
                        row_lo[2*2+1][j] <= (LL[2*4+j] - LH[2*4+j]) >>> 1;
                        row_lo[2*3  ][j] <= (LL[3*4+j] + LH[3*4+j]) >>> 1;
                        row_lo[2*3+1][j] <= (LL[3*4+j] - LH[3*4+j]) >>> 1;
                        // Rebuild row_hi from HL and HH
                        row_hi[2*0  ][j] <= (HL[0*4+j] + HH[0*4+j]) >>> 1;
                        row_hi[2*0+1][j] <= (HL[0*4+j] - HH[0*4+j]) >>> 1;
                        row_hi[2*1  ][j] <= (HL[1*4+j] + HH[1*4+j]) >>> 1;
                        row_hi[2*1+1][j] <= (HL[1*4+j] - HH[1*4+j]) >>> 1;
                        row_hi[2*2  ][j] <= (HL[2*4+j] + HH[2*4+j]) >>> 1;
                        row_hi[2*2+1][j] <= (HL[2*4+j] - HH[2*4+j]) >>> 1;
                        row_hi[2*3  ][j] <= (HL[3*4+j] + HH[3*4+j]) >>> 1;
                        row_hi[2*3+1][j] <= (HL[3*4+j] - HH[3*4+j]) >>> 1;
                    end
                    state <= S_COLIDWT;
                    row   <= 0;
                end

                // ── Inverse row DWT: reconstruct 8 pixels from lo+hi ─────────
                S_COLIDWT: begin
                    for (j = 0; j < 4; j = j + 1) begin
                        tile[8*row + 2*j    ] <= (row_lo[row][j] + row_hi[row][j]) >>> 1;
                        tile[8*row + 2*j + 1] <= (row_lo[row][j] - row_hi[row][j]) >>> 1;
                    end
                    if (row == 7) state <= S_STORE;
                    else          row <= row + 1;
                end

                // ── Clamp and store pixel output ──────────────────────────────
                S_STORE: begin
                    for (i = 0; i < 64; i = i + 1) begin
                        if (tile[i] < 0)        pixel_out[i] <= 8'h00;
                        else if (tile[i] > 255) pixel_out[i] <= 8'hFF;
                        else                    pixel_out[i] <= tile[i][7:0];
                    end
                    state <= S_DONE;
                end

                S_DONE: begin
                    done  <= 1;
                    state <= S_IDLE;
                end

                default: state <= S_IDLE;
            endcase
        end
    end
endmodule
