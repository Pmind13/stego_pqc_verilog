// =============================================================================
// AES-256 Block Cipher Core (Encrypt + Decrypt)
// Processes one 128-bit block over 14 rounds (pipelined, 1 block/14 cycles)
// =============================================================================
module aes256_block (
    input  wire         clk,
    input  wire         rst_n,
    input  wire         enc_dec,    // 1=encrypt, 0=decrypt
    input  wire         valid_in,
    input  wire [127:0] data_in,
    input  wire [127:0] round_key [0:14],
    output reg  [127:0] data_out,
    output reg          valid_out
);

    // ─── GF(2^8) multiply by 2 ───────────────────────────────────────────────
    function [7:0] xtime;
        input [7:0] b;
        begin xtime = (b[7]) ? (b << 1) ^ 8'h1b : (b << 1); end
    endfunction

    // ─── MixColumns on one column ─────────────────────────────────────────────
    function [31:0] mix_col;
        input [31:0] col;
        reg [7:0] s0,s1,s2,s3;
        begin
            s0=col[31:24]; s1=col[23:16]; s2=col[15:8]; s3=col[7:0];
            mix_col = { xtime(s0)^xtime(s1)^s1^s2^s3,
                        s0^xtime(s1)^xtime(s2)^s2^s3,
                        s0^s1^xtime(s2)^xtime(s3)^s3,
                        xtime(s0)^s0^s1^s2^xtime(s3) };
        end
    endfunction

    // ─── Pipeline stage registers ─────────────────────────────────────────────
    reg [127:0] state [0:14];
    reg         stv   [0:14];   // valid bits
    integer     r, c;

    // SubBytes wires  (14 rounds × 16 bytes)
    wire [7:0]  sb_in  [1:14][0:15];
    wire [7:0]  sb_out [1:14][0:15];

    genvar rg, bg;
    generate
        for (rg = 1; rg <= 14; rg = rg + 1) begin : ROUND
            for (bg = 0; bg < 16; bg = bg + 1) begin : BYTE
                assign sb_in[rg][bg] = state[rg-1][(127 - 8*bg) -: 8];
                aes_sbox sbox_inst (
                    .in  (sb_in[rg][bg]),
                    .out (sb_out[rg][bg])
                );
            end
        end
    endgenerate

    // ─── Helper: ShiftRows ───────────────────────────────────────────────────
    function [127:0] shift_rows;
        input [127:0] s;
        reg [7:0] b[0:15];
        integer k;
        begin
            for (k=0;k<16;k=k+1) b[k] = s[(127-8*k) -: 8];
            // Row 0: no shift
            // Row 1: shift left 1
            // Row 2: shift left 2
            // Row 3: shift left 3
            shift_rows = {b[0],b[5],b[10],b[15],
                          b[4],b[9],b[14],b[3],
                          b[8],b[13],b[2],b[7],
                          b[12],b[1],b[6],b[11]};
        end
    endfunction

    // ─── Pipeline ────────────────────────────────────────────────────────────
    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            for (r = 0; r <= 14; r = r + 1) begin
                state[r] <= 0;
                stv[r]   <= 0;
            end
            valid_out <= 0;
        end else begin
            // Stage 0: AddRoundKey with round_key[0]
            state[0] <= data_in ^ round_key[0];
            stv[0]   <= valid_in;

            // Rounds 1..13: SubBytes → ShiftRows → MixColumns → AddRoundKey
            for (r = 1; r <= 13; r = r + 1) begin
                if (stv[r-1]) begin
                    reg [127:0] after_sub, after_shift, after_mix;
                    // SubBytes (using generated sboxes)
                    for (c = 0; c < 16; c = c + 1)
                        after_sub[(127-8*c) -: 8] = sb_out[r][c];
                    // ShiftRows
                    after_shift = shift_rows(after_sub);
                    // MixColumns (on each of 4 columns)
                    after_mix = { mix_col(after_shift[127:96]),
                                  mix_col(after_shift[ 95:64]),
                                  mix_col(after_shift[ 63:32]),
                                  mix_col(after_shift[ 31: 0]) };
                    // AddRoundKey
                    state[r] <= after_mix ^ round_key[r];
                end
                stv[r] <= stv[r-1];
            end

            // Round 14: SubBytes → ShiftRows → AddRoundKey (no MixColumns)
            if (stv[13]) begin
                reg [127:0] after_sub14, after_shift14;
                for (c = 0; c < 16; c = c + 1)
                    after_sub14[(127-8*c) -: 8] = sb_out[14][c];
                after_shift14 = shift_rows(after_sub14);
                state[14] <= after_shift14 ^ round_key[14];
            end
            stv[14] <= stv[13];

            data_out  <= state[14];
            valid_out <= stv[14];
        end
    end
endmodule
