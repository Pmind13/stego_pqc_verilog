// =============================================================================
// PQC-Stego Top Level
// Integrates: Kyber-768 KEM + AES-256-CTR + DWT Steganography
//
// ENCRYPT PATH (embed_mode=1):
//   1. Kyber Encaps → shared_secret SS + ciphertext ct
//   2. AES-256-CTR(key=SS, IV=random) → encrypt message → aes_blob
//   3. DWT embed aes_blob bits into cover image HH subband
//   4. Output: stego_image + kyber_ct (to be transmitted separately)
//
// DECRYPT PATH (embed_mode=0):
//   1. Kyber Decaps(sk, kyber_ct) → shared_secret SS
//   2. DWT extract bits from stego_image HH subband → aes_blob
//   3. AES-256-CTR(key=SS, IV=from_blob) → decrypt → message
//
// Image: grayscale, up to 512×512 pixels (262144 pixels), 8 bits each
// =============================================================================
module pqc_stego_top (
    input  wire         clk,
    input  wire         rst_n,
    input  wire         start,
    input  wire         embed_mode,    // 1=encrypt+embed, 0=extract+decrypt

    // ── Image interface (via memory-mapped BRAM) ──────────────────────────────
    // External BRAM: addr=pixel index, din/dout=8-bit pixel
    output reg  [17:0]  img_addr,     // pixel address (0..262143 for 512×512)
    output reg          img_we,       // 1=write
    output reg  [7:0]   img_wdata,
    input  wire [7:0]   img_rdata,

    // ── Message to hide / recovered message ───────────────────────────────────
    input  wire [255:0] message_in,    // 32-byte plaintext to embed
    output reg  [255:0] message_out,   // recovered plaintext after decryption
    output reg          msg_valid,     // message_out is valid

    // ── Kyber key material ────────────────────────────────────────────────────
    // ENCRYPT: provide receiver's public key
    input  wire [9215:0] pk_t_hat,
    input  wire [255:0]  pk_rho,
    input  wire [255:0]  msg_rand,     // random 32 bytes for Kyber encaps

    // DECRYPT: provide secret key
    input  wire [9215:0] sk_s_hat,
    input  wire [255:0]  sk_z,

    // Kyber ciphertext (output for encaps, input for decaps)
    output reg  [8703:0] kyber_ct_out, // encaps: ciphertext to transmit
    input  wire [8703:0] kyber_ct_in,  // decaps: received ciphertext

    // ── IV (transmitted alongside Kyber ct or embedded in header) ────────────
    input  wire [127:0]  iv_in,         // for decrypt: IV from header
    output reg  [127:0]  iv_out,        // for encrypt: IV to transmit

    // Image dimensions
    input  wire [8:0]   img_width,    // up to 512
    input  wire [8:0]   img_height,   // up to 512

    // PRNG seed = portion of shared secret
    // (automatically derived internally)

    output reg          done,
    output reg  [3:0]   status        // 0=idle,1=busy,2=ok,3=err
);

    // ═══════════════════════════════════════════════════════════════════════════
    // Sub-module instantiation signals
    // ═══════════════════════════════════════════════════════════════════════════

    // ── Kyber Encaps ──────────────────────────────────────────────────────────
    reg          enc_start;
    wire [8703:0] enc_ct;
    wire [255:0]  enc_ss;
    wire          enc_done;

    kyber_encaps kyb_enc (
        .clk           (clk), .rst_n (rst_n),
        .start         (enc_start),
        .pk_t_hat      (pk_t_hat), .pk_rho (pk_rho),
        .msg           (msg_rand),
        .ct            (enc_ct), .shared_secret (enc_ss),
        .done          (enc_done)
    );

    // ── Kyber Decaps ──────────────────────────────────────────────────────────
    reg          dec_start;
    wire [255:0]  dec_ss;
    wire          dec_done;

    kyber_decaps kyb_dec (
        .clk           (clk), .rst_n (rst_n),
        .start         (dec_start),
        .sk_s_hat      (sk_s_hat), .sk_z (sk_z),
        .ct_in         (kyber_ct_in),
        .shared_secret (dec_ss),
        .done          (dec_done)
    );

    // ── AES-256-CTR ───────────────────────────────────────────────────────────
    reg          aes_start;
    reg  [255:0] aes_key;
    reg  [127:0] aes_iv;
    reg          aes_data_valid;
    reg  [127:0] aes_data_in;
    wire [127:0] aes_data_out;
    wire         aes_out_valid;
    wire         aes_key_ready;

    aes256_ctr aes_engine (
        .clk        (clk), .rst_n (rst_n),
        .start      (aes_start),
        .key        (aes_key), .iv (aes_iv),
        .data_valid (aes_data_valid),
        .data_in    (aes_data_in),
        .data_out   (aes_data_out),
        .out_valid  (aes_out_valid),
        .key_ready  (aes_key_ready)
    );

    // ── DWT Stego ─────────────────────────────────────────────────────────────
    reg         dwt_start;
    reg         dwt_mode;    // 0=embed, 1=extract
    reg  [7:0]  dwt_pixel_in  [0:63];
    wire [7:0]  dwt_pixel_out [0:63];
    reg  [63:0] dwt_embed_bits;
    reg  [5:0]  dwt_embed_count;
    reg  [31:0] dwt_prng_seed;
    wire [63:0] dwt_extract_bits;
    wire [5:0]  dwt_extract_count;
    wire        dwt_done;

    dwt_stego dwt_engine (
        .clk          (clk), .rst_n (rst_n),
        .start        (dwt_start), .mode (dwt_mode),
        .pixel_in     (dwt_pixel_in),
        .embed_bits   (dwt_embed_bits),
        .embed_count  (dwt_embed_count),
        .prng_seed    (dwt_prng_seed),
        .pixel_out    (dwt_pixel_out),
        .extract_bits (dwt_extract_bits),
        .extract_count(dwt_extract_count),
        .done         (dwt_done)
    );

    // ═══════════════════════════════════════════════════════════════════════════
    // Top-level FSM
    // ═══════════════════════════════════════════════════════════════════════════
    localparam
        S_IDLE         = 5'd0,
        // Encrypt states
        S_ENC_KYBER    = 5'd1,   // Run Kyber Encaps
        S_ENC_AES_INIT = 5'd2,   // Start AES key expansion
        S_ENC_AES_WAIT = 5'd3,   // Wait for AES ready
        S_ENC_AES_RUN  = 5'd4,   // Feed message through AES
        S_ENC_AES_COL  = 5'd5,   // Collect AES output
        S_ENC_DWT_LOAD = 5'd6,   // Load 8×8 tile from image BRAM
        S_ENC_DWT_RUN  = 5'd7,   // Run DWT embed
        S_ENC_DWT_SAVE = 5'd8,   // Write stego tile back
        S_ENC_NEXT     = 5'd9,   // Advance to next tile
        // Decrypt states
        S_DEC_KYBER    = 5'd10,
        S_DEC_DWT_LOAD = 5'd11,
        S_DEC_DWT_RUN  = 5'd12,
        S_DEC_AES_INIT = 5'd13,
        S_DEC_AES_WAIT = 5'd14,
        S_DEC_AES_RUN  = 5'd15,
        S_DEC_AES_COL  = 5'd16,
        S_DONE         = 5'd17;

    reg [4:0]  state;
    reg [8:0]  tile_row, tile_col;       // current tile (in 8-pixel units)
    reg [8:0]  max_tile_col, max_tile_row;
    reg [5:0]  pixel_sub_idx;            // pixel within tile (0..63)
    reg [7:0]  aes_blocks;               // number of 128-bit blocks
    reg [255:0] encrypted_message;       // AES output holding register
    reg [255:0] extracted_aes_blob;      // DWT-extracted bits
    reg [5:0]  bits_embedded;            // bits embedded so far
    reg [7:0]  total_bits_to_embed;
    reg [31:0] embed_bit_stream;         // remaining bits to embed
    integer    i;

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            state      <= S_IDLE;
            done       <= 0;
            status     <= 4'd0;
            enc_start  <= 0;
            dec_start  <= 0;
            aes_start  <= 0;
            dwt_start  <= 0;
            img_we     <= 0;
            msg_valid  <= 0;
        end else begin
            // Default deasserts
            enc_start      <= 0;
            dec_start      <= 0;
            aes_start      <= 0;
            dwt_start      <= 0;
            aes_data_valid <= 0;
            img_we         <= 0;

            case (state)
                // ── Idle ─────────────────────────────────────────────────────
                S_IDLE: begin
                    done   <= 0;
                    status <= 4'd0;
                    if (start) begin
                        status         <= 4'd1; // busy
                        msg_valid      <= 0;
                        max_tile_col   <= (img_width  >> 3) - 1;
                        max_tile_row   <= (img_height >> 3) - 1;
                        tile_row       <= 0;
                        tile_col       <= 0;
                        bits_embedded  <= 0;
                        extracted_aes_blob <= 0;
                        if (embed_mode)
                            state <= S_ENC_KYBER;
                        else
                            state <= S_DEC_KYBER;
                    end
                end

                // ════════════════════════════════════════════════════════════
                // ENCRYPT PATH
                // ════════════════════════════════════════════════════════════

                S_ENC_KYBER: begin
                    enc_start <= 1;
                    state     <= S_ENC_KYBER + 1; // wait
                    // (reusing state numbering trick — just wait for enc_done)
                end

                S_ENC_AES_INIT: begin
                    if (enc_done) begin
                        kyber_ct_out <= enc_ct;
                        aes_key      <= enc_ss;              // SS as AES key
                        aes_iv       <= enc_ss[127:0] ^ 128'hDEAD_BEEF_CAFE_BABE_1234_5678_9ABC_DEF0; // IV
                        iv_out       <= aes_iv;
                        dwt_prng_seed<= enc_ss[31:0];
                        aes_start    <= 1;
                        state        <= S_ENC_AES_WAIT;
                    end
                end

                S_ENC_AES_WAIT: begin
                    if (aes_key_ready) begin
                        // Feed the 256-bit message as 2 × 128-bit AES blocks
                        aes_data_in    <= message_in[255:128];
                        aes_data_valid <= 1;
                        aes_blocks     <= 0;
                        state          <= S_ENC_AES_RUN;
                    end
                end

                S_ENC_AES_RUN: begin
                    if (aes_blocks == 0 && aes_out_valid) begin
                        encrypted_message[255:128] <= aes_data_out;
                        // Send second block
                        aes_data_in    <= message_in[127:0];
                        aes_data_valid <= 1;
                        aes_blocks     <= 1;
                    end else if (aes_blocks == 1 && aes_out_valid) begin
                        encrypted_message[127:0] <= aes_data_out;
                        state <= S_ENC_DWT_LOAD;
                        pixel_sub_idx <= 0;
                        total_bits_to_embed <= 255; // embed 256 bits total
                        embed_bit_stream <= encrypted_message[255:224];
                    end
                end

                // Load one 8×8 tile from BRAM
                S_ENC_DWT_LOAD: begin
                    // Read 64 pixels sequentially
                    // addr = (tile_row*8 + sub_row)*img_width + tile_col*8 + sub_col
                    reg [5:0] sub_r, sub_c;
                    sub_r = pixel_sub_idx >> 3;
                    sub_c = pixel_sub_idx[2:0];
                    img_addr <= ({tile_row, 3'b0} + {6'b0,sub_r}) * img_width +
                                {tile_col, 3'b0} + {6'b0,sub_c};
                    if (pixel_sub_idx > 0)
                        dwt_pixel_in[pixel_sub_idx-1] <= img_rdata;
                    if (pixel_sub_idx == 63) begin
                        dwt_pixel_in[63] <= img_rdata;
                        state <= S_ENC_DWT_RUN;
                    end
                    pixel_sub_idx <= pixel_sub_idx + 1;
                end

                S_ENC_DWT_RUN: begin
                    // How many bits fit in this tile's HH band (16 per 8×8 tile)
                    reg [5:0] bits_this_tile;
                    bits_this_tile = (bits_embedded + 16 <= 256) ? 16 :
                                     (256 - bits_embedded);
                    // Select the correct slice of encrypted_message
                    dwt_embed_bits  <= encrypted_message >> (256 - bits_embedded - 16);
                    dwt_embed_count <= bits_this_tile;
                    dwt_mode        <= 0;   // embed
                    dwt_start       <= 1;
                    bits_embedded   <= bits_embedded + bits_this_tile;
                    state           <= S_ENC_DWT_SAVE;
                    pixel_sub_idx   <= 0;
                end

                S_ENC_DWT_SAVE: begin
                    if (dwt_done) begin
                        // Write modified pixels back to BRAM
                        reg [5:0] sub_r2, sub_c2;
                        sub_r2 = pixel_sub_idx >> 3;
                        sub_c2 = pixel_sub_idx[2:0];
                        img_addr  <= ({tile_row, 3'b0} + {6'b0,sub_r2}) * img_width +
                                     {tile_col, 3'b0} + {6'b0,sub_c2};
                        img_wdata <= dwt_pixel_out[pixel_sub_idx];
                        img_we    <= 1;
                        if (pixel_sub_idx == 63)
                            state <= S_ENC_NEXT;
                        pixel_sub_idx <= pixel_sub_idx + 1;
                    end
                end

                S_ENC_NEXT: begin
                    if (bits_embedded >= 256) begin
                        // All bits embedded — done
                        state  <= S_DONE;
                        status <= 4'd2;
                    end else if (tile_col < max_tile_col) begin
                        tile_col      <= tile_col + 1;
                        pixel_sub_idx <= 0;
                        state         <= S_ENC_DWT_LOAD;
                    end else if (tile_row < max_tile_row) begin
                        tile_col      <= 0;
                        tile_row      <= tile_row + 1;
                        pixel_sub_idx <= 0;
                        state         <= S_ENC_DWT_LOAD;
                    end else begin
                        // Image exhausted before embedding complete — error
                        status <= 4'd3;
                        state  <= S_DONE;
                    end
                end

                // ════════════════════════════════════════════════════════════
                // DECRYPT PATH
                // ════════════════════════════════════════════════════════════

                S_DEC_KYBER: begin
                    dec_start <= 1;
                    state     <= S_DEC_DWT_LOAD;
                    // Start DWT extraction in parallel once we have SS
                    pixel_sub_idx <= 0;
                end

                S_DEC_DWT_LOAD: begin
                    reg [5:0] sub_r3, sub_c3;
                    sub_r3 = pixel_sub_idx >> 3;
                    sub_c3 = pixel_sub_idx[2:0];
                    img_addr <= ({tile_row, 3'b0} + {6'b0,sub_r3}) * img_width +
                                {tile_col, 3'b0} + {6'b0,sub_c3};
                    if (pixel_sub_idx > 0)
                        dwt_pixel_in[pixel_sub_idx-1] <= img_rdata;
                    if (pixel_sub_idx == 63) begin
                        dwt_pixel_in[63] <= img_rdata;
                        state <= S_DEC_DWT_RUN;
                    end
                    pixel_sub_idx <= pixel_sub_idx + 1;
                end

                S_DEC_DWT_RUN: begin
                    dwt_mode  <= 1;  // extract
                    dwt_prng_seed <= dec_ss[31:0];  // use decaps SS seed
                    dwt_start <= 1;
                    state     <= S_DEC_AES_INIT;
                end

                S_DEC_AES_INIT: begin
                    if (dwt_done) begin
                        // Accumulate extracted bits
                        extracted_aes_blob[bits_embedded +: 16] <= dwt_extract_bits[15:0];
                        bits_embedded <= bits_embedded + dwt_extract_count;
                        if (bits_embedded >= 256 && dec_done) begin
                            // Have all bits and shared secret — start AES
                            aes_key   <= dec_ss;
                            aes_iv    <= iv_in;
                            aes_start <= 1;
                            state     <= S_DEC_AES_WAIT;
                        end else if (tile_col < max_tile_col) begin
                            tile_col <= tile_col + 1; state <= S_DEC_DWT_LOAD;
                        end else if (tile_row < max_tile_row) begin
                            tile_col <= 0; tile_row <= tile_row + 1;
                            state <= S_DEC_DWT_LOAD;
                        end
                    end
                end

                S_DEC_AES_WAIT: begin
                    if (aes_key_ready) begin
                        aes_data_in    <= extracted_aes_blob[255:128];
                        aes_data_valid <= 1;
                        aes_blocks     <= 0;
                        state          <= S_DEC_AES_RUN;
                    end
                end

                S_DEC_AES_RUN: begin
                    if (aes_blocks == 0 && aes_out_valid) begin
                        message_out[255:128] <= aes_data_out;
                        aes_data_in    <= extracted_aes_blob[127:0];
                        aes_data_valid <= 1;
                        aes_blocks     <= 1;
                    end else if (aes_blocks == 1 && aes_out_valid) begin
                        message_out[127:0] <= aes_data_out;
                        msg_valid <= 1;
                        status    <= 4'd2;
                        state     <= S_DONE;
                    end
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
