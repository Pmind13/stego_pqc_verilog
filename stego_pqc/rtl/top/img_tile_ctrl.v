// =============================================================================
// Image Tile Controller
// Manages reading/writing full images as 8×8 tiles for the DWT engine.
// Supports grayscale images up to 512×512 (stored in external BRAM).
//
// Provides a clean tile-based interface to pqc_stego_top, hiding all
// address computation and BRAM sequencing.
//
// Tile scan order: left-to-right, top-to-bottom (raster order).
// =============================================================================
module img_tile_ctrl (
    input  wire         clk,
    input  wire         rst_n,

    // Control
    input  wire         start_read,   // begin reading a tile (tile_row/col set)
    input  wire         start_write,  // begin writing a tile back
    input  wire [6:0]   tile_row,     // tile row index (0..63 for 512px)
    input  wire [6:0]   tile_col,     // tile col index
    input  wire [8:0]   img_stride,   // image width in pixels (must be mult of 8)

    // Tile data interface
    output reg  [7:0]   tile_rdata [0:63],  // pixels read from BRAM
    input  wire [7:0]   tile_wdata [0:63],  // pixels to write to BRAM
    output reg          tile_done,           // read or write complete

    // BRAM interface (external single-port BRAM)
    output reg  [17:0]  bram_addr,
    output reg          bram_we,
    output reg  [7:0]   bram_wdata,
    input  wire [7:0]   bram_rdata
);

    reg [5:0] pix_idx;   // pixel within tile (0..63)
    reg       writing;

    // Compute BRAM address for pixel (sub_r, sub_c) in tile (tile_row, tile_col)
    // addr = (tile_row*8 + sub_r)*stride + tile_col*8 + sub_c
    wire [2:0] sub_r = pix_idx[5:3];
    wire [2:0] sub_c = pix_idx[2:0];
    wire [17:0] base_row = ({4'b0, tile_row, 3'b0} + {5'b0, sub_r}) * {9'b0, img_stride};
    wire [17:0] base_col = {4'b0, tile_col, 3'b0} + {5'b0, sub_c};
    wire [17:0] pixel_addr = base_row + base_col;

    localparam S_IDLE  = 2'd0,
               S_READ  = 2'd1,
               S_WRITE = 2'd2,
               S_DONE  = 2'd3;
    reg [1:0] state;

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            state     <= S_IDLE;
            tile_done <= 0;
            bram_we   <= 0;
            pix_idx   <= 0;
        end else begin
            bram_we   <= 0;
            tile_done <= 0;

            case (state)
                S_IDLE: begin
                    pix_idx <= 0;
                    if (start_read) begin
                        writing <= 0;
                        state   <= S_READ;
                    end else if (start_write) begin
                        writing <= 1;
                        state   <= S_WRITE;
                    end
                end

                // Read: issue address, capture data next cycle
                S_READ: begin
                    bram_addr <= pixel_addr;
                    if (pix_idx > 0)
                        tile_rdata[pix_idx-1] <= bram_rdata;
                    if (pix_idx == 63) begin
                        // Need one more cycle for last pixel
                        state <= S_DONE;
                    end
                    pix_idx <= pix_idx + 1;
                end

                // Write: drive address + data + we
                S_WRITE: begin
                    bram_addr  <= pixel_addr;
                    bram_wdata <= tile_wdata[pix_idx];
                    bram_we    <= 1;
                    if (pix_idx == 63) state <= S_DONE;
                    pix_idx <= pix_idx + 1;
                end

                S_DONE: begin
                    if (!writing) tile_rdata[63] <= bram_rdata; // capture last read pixel
                    tile_done <= 1;
                    state     <= S_IDLE;
                end
            endcase
        end
    end
endmodule


// =============================================================================
// Bit Stream Packer / Unpacker
// Packs AES output (128-bit blocks) into a serial bit stream for DWT embedding.
// Unpacks extracted DWT bits back into 128-bit blocks for AES decryption.
// =============================================================================
module bit_stream_ctrl #(
    parameter TOTAL_BITS = 256   // total bits to embed (2 × 128-bit AES blocks)
)(
    input  wire         clk,
    input  wire         rst_n,
    input  wire         start,
    input  wire         mode,   // 0=pack (for embed), 1=unpack (for extract)

    // AES side (pack mode: input; unpack mode: output)
    input  wire [127:0] aes_block_0,  // IV or first block
    input  wire [127:0] aes_block_1,  // encrypted message
    output reg  [127:0] out_block_0,
    output reg  [127:0] out_block_1,
    output reg          blocks_ready,

    // DWT side
    output reg  [63:0]  dwt_bits,       // bits to embed in this tile
    output reg  [5:0]   dwt_bit_count,  // how many valid bits this tile (≤16)
    input  wire [63:0]  dwt_extracted,  // bits extracted from tile
    input  wire [5:0]   dwt_ext_count,
    input  wire         dwt_done,

    // Progress
    output reg  [8:0]   bits_done,      // total bits processed
    output reg          stream_done     // all TOTAL_BITS processed
);

    reg [255:0] shift_reg;  // holds the full 256-bit payload
    reg [8:0]   bit_ptr;    // current bit position

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            bit_ptr      <= 0;
            bits_done    <= 0;
            stream_done  <= 0;
            blocks_ready <= 0;
        end else begin
            stream_done  <= 0;
            blocks_ready <= 0;

            if (start) begin
                if (!mode) begin
                    // Pack mode: load AES output into shift register
                    // Format: [IV 128b] || [Ciphertext 128b]
                    shift_reg <= {aes_block_0, aes_block_1};
                    bit_ptr   <= 0;
                end else begin
                    // Unpack mode: clear shift register for incoming bits
                    shift_reg <= 0;
                    bit_ptr   <= 0;
                end
                bits_done <= 0;
            end

            if (!mode && !stream_done) begin
                // Pack: supply bits to DWT each tile (16 bits per tile max)
                if (bit_ptr < TOTAL_BITS) begin
                    reg [5:0] avail;
                    avail = (TOTAL_BITS - bit_ptr >= 16) ? 16 : (TOTAL_BITS - bit_ptr);
                    dwt_bits      <= {48'b0, shift_reg[255-bit_ptr -: 16]};
                    dwt_bit_count <= avail;
                    bit_ptr       <= bit_ptr + avail;
                    bits_done     <= bit_ptr + avail;
                end else begin
                    stream_done <= 1;
                end
            end

            if (mode && dwt_done && !stream_done) begin
                // Unpack: absorb DWT-extracted bits
                if (bit_ptr < TOTAL_BITS) begin
                    shift_reg[255-bit_ptr -: 16] <= dwt_extracted[15:0];
                    bit_ptr  <= bit_ptr + dwt_ext_count;
                    bits_done<= bit_ptr + dwt_ext_count;
                    if (bit_ptr + dwt_ext_count >= TOTAL_BITS) begin
                        out_block_0  <= shift_reg[255:128];
                        out_block_1  <= shift_reg[127:0];
                        blocks_ready <= 1;
                        stream_done  <= 1;
                    end
                end
            end
        end
    end
endmodule
