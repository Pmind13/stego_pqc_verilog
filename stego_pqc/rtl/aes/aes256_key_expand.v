// =============================================================================
// AES-256 Key Expansion
// Generates 15 round keys (240 bytes) from a 256-bit key
// Clocked pipeline: outputs one 32-bit word per cycle
// =============================================================================
module aes256_key_expand (
    input  wire         clk,
    input  wire         rst_n,
    input  wire         start,
    input  wire [255:0] key_in,       // 256-bit original key
    output reg  [127:0] round_key [0:14], // 15 round keys
    output reg          done
);

    // Internal round key words (60 words × 32 bits)
    reg [31:0] W [0:59];
    reg [5:0]  gen_idx;   // word generation index 0..59
    wire [7:0] s0,s1,s2,s3;
    reg  [31:0] temp;
    reg  [3:0]  rcon_idx;

    // Rcon table
    reg [7:0] RCON [0:6];
    initial begin
        RCON[0]=8'h01; RCON[1]=8'h02; RCON[2]=8'h04; RCON[3]=8'h08;
        RCON[4]=8'h10; RCON[5]=8'h20; RCON[6]=8'h40;
    end

    // S-Box instantiations for SubWord
    aes_sbox sb0(.in(temp[23:16]), .out(s0));
    aes_sbox sb1(.in(temp[15: 8]), .out(s1));
    aes_sbox sb2(.in(temp[ 7: 0]), .out(s2));
    aes_sbox sb3(.in(temp[31:24]), .out(s3)); // rotated

    wire [31:0] subword = {s0, s1, s2, s3};

    integer i;
    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            gen_idx  <= 0;
            rcon_idx <= 0;
            done     <= 0;
        end else if (start && gen_idx == 0) begin
            // Load the first 8 words directly from key
            W[0] <= key_in[255:224]; W[1] <= key_in[223:192];
            W[2] <= key_in[191:160]; W[3] <= key_in[159:128];
            W[4] <= key_in[127: 96]; W[5] <= key_in[ 95: 64];
            W[6] <= key_in[ 63: 32]; W[7] <= key_in[ 31:  0];
            gen_idx  <= 8;
            rcon_idx <= 0;
            done     <= 0;
        end else if (gen_idx >= 8 && gen_idx < 60) begin
            temp <= W[gen_idx - 1];
            if (gen_idx % 8 == 0) begin
                // SubWord(RotWord(temp)) XOR Rcon
                W[gen_idx] <= W[gen_idx-8] ^ subword ^ {RCON[rcon_idx], 24'h000000};
                rcon_idx   <= rcon_idx + 1;
            end else if (gen_idx % 8 == 4) begin
                W[gen_idx] <= W[gen_idx-8] ^ subword;
            end else begin
                W[gen_idx] <= W[gen_idx-8] ^ W[gen_idx-1];
            end
            gen_idx <= gen_idx + 1;
        end else if (gen_idx == 60) begin
            // Pack into 15 round keys of 128 bits
            for (i = 0; i < 15; i = i + 1)
                round_key[i] <= {W[4*i], W[4*i+1], W[4*i+2], W[4*i+3]};
            done    <= 1;
            gen_idx <= 0;
        end
    end
endmodule
