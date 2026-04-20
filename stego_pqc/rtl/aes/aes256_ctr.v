// =============================================================================
// AES-256-CTR Mode Engine
// Encrypts/Decrypts a stream of 128-bit blocks using counter mode.
// CTR mode: same core for encrypt and decrypt (XOR keystream).
// Interface: feed blocks sequentially, valid/ready handshake.
// =============================================================================
module aes256_ctr (
    input  wire         clk,
    input  wire         rst_n,
    input  wire         start,        // pulse to load key+IV and begin
    input  wire [255:0] key,          // 256-bit AES key (= Kyber shared secret)
    input  wire [127:0] iv,           // 128-bit IV / nonce (sent with ciphertext)
    input  wire         data_valid,   // input block valid
    input  wire [127:0] data_in,      // plaintext or ciphertext block
    output wire [127:0] data_out,     // XOR'd output block
    output wire         out_valid,    // output block valid
    output wire         key_ready     // key expansion done, ready for data
);

    // ── Key Expansion ────────────────────────────────────────────────────────
    wire [127:0] round_key [0:14];
    wire         kexp_done;
    reg          kexp_start;

    aes256_key_expand kexp (
        .clk       (clk),
        .rst_n     (rst_n),
        .start     (kexp_start),
        .key_in    (key),
        .round_key (round_key),
        .done      (kexp_done)
    );

    assign key_ready = kexp_done;

    // ── Counter ──────────────────────────────────────────────────────────────
    reg [127:0] counter;
    reg         ctr_valid;   // feed the block cipher

    // ── AES Block (encrypts the counter) ─────────────────────────────────────
    wire [127:0] keystream;
    wire         ks_valid;

    aes256_block aes_core (
        .clk       (clk),
        .rst_n     (rst_n),
        .enc_dec   (1'b1),      // always encrypt counter
        .valid_in  (ctr_valid),
        .data_in   (counter),
        .round_key (round_key),
        .data_out  (keystream),
        .valid_out (ks_valid)
    );

    // ── Input FIFO (depth 16 blocks) to compensate AES latency ───────────────
    // Simple shift-register FIFO for data alignment
    reg [127:0] data_fifo [0:15];
    reg [3:0]   fifo_wr, fifo_rd;
    reg [4:0]   fifo_cnt;

    // ── Control FSM ──────────────────────────────────────────────────────────
    localparam S_IDLE  = 2'd0,
               S_KEXP  = 2'd1,
               S_READY = 2'd2;
    reg [1:0] state;

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            state      <= S_IDLE;
            kexp_start <= 0;
            counter    <= 0;
            ctr_valid  <= 0;
            fifo_wr    <= 0;
            fifo_rd    <= 0;
            fifo_cnt   <= 0;
        end else begin
            kexp_start <= 0;
            ctr_valid  <= 0;

            case (state)
                S_IDLE: begin
                    if (start) begin
                        counter    <= iv;
                        kexp_start <= 1;
                        state      <= S_KEXP;
                    end
                end

                S_KEXP: begin
                    if (kexp_done) state <= S_READY;
                end

                S_READY: begin
                    // Accept incoming data into FIFO
                    if (data_valid && fifo_cnt < 16) begin
                        data_fifo[fifo_wr] <= data_in;
                        fifo_wr            <= fifo_wr + 1;
                        fifo_cnt           <= fifo_cnt + 1;
                        // Submit counter block to AES
                        ctr_valid <= 1;
                    end

                    // Drain FIFO on keystream output
                    if (ks_valid && fifo_cnt > 0) begin
                        fifo_rd  <= fifo_rd + 1;
                        fifo_cnt <= fifo_cnt - 1;
                        counter  <= counter + 1; // increment counter
                    end
                end
            endcase
        end
    end

    // ── Output XOR ───────────────────────────────────────────────────────────
    assign data_out  = ks_valid ? (keystream ^ data_fifo[fifo_rd]) : 128'b0;
    assign out_valid = ks_valid;

endmodule
