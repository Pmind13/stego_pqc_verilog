// =============================================================================
// Kyber-768 Key Generation (KeyGen)
//
// Inputs:  32-byte random seed d
// Outputs: Public key  pk = (NTT(t), rho)    [1184 bytes]
//          Secret key  sk = (NTT(s), pk, H(pk), z)
//
// Algorithm (FIPS 203 Algorithm 12 - K-PKE.KeyGen):
//   1. (rho, sigma) = G(d)       -- 64-byte hash of seed
//   2. A_hat = SampleNTT(rho)    -- k×k matrix in NTT domain
//   3. s = CBD(PRF(sigma, 0..k-1))
//   4. e = CBD(PRF(sigma, k..2k-1))
//   5. s_hat = NTT(s)
//   6. e_hat = NTT(e)
//   7. t_hat = A_hat * s_hat + e_hat
// =============================================================================
module kyber_keygen (
    input  wire         clk,
    input  wire         rst_n,
    input  wire         start,
    input  wire [255:0] seed_d,        // 32-byte random seed

    // Public key outputs
    output reg  [9215:0] pk_t_hat,    // packed NTT(t): 3 polys × 256 × 12 bits
    output reg  [255:0]  pk_rho,      // 32-byte rho seed for A

    // Secret key outputs
    output reg  [9215:0] sk_s_hat,    // packed NTT(s): 3 polys × 256 × 12 bits
    output reg  [255:0]  sk_z,        // rejection randomness (32 bytes)

    output reg           done
);

    localparam [12:0] Q = 3329;
    localparam K = 3;

    // ── NTT engine (shared, multiplexed) ─────────────────────────────────────
    reg  [11:0] ntt_in  [0:255];
    wire [11:0] ntt_out [0:255];
    reg         ntt_start, ntt_inv;
    wire        ntt_done;

    kyber_ntt ntt_kg (
        .clk(clk), .rst_n(rst_n),
        .start(ntt_start), .inv(ntt_inv),
        .poly_in(ntt_in), .poly_out(ntt_out),
        .done(ntt_done)
    );

    // ── Polynomial storage ────────────────────────────────────────────────────
    reg [11:0] s [0:2][0:255];   // secret polynomials (before NTT)
    reg [11:0] e [0:2][0:255];   // error polynomials  (before NTT)
    reg [11:0] s_hat [0:2][0:255];
    reg [11:0] e_hat [0:2][0:255];
    reg [11:0] t_hat [0:2][0:255];

    // A_hat: k×k matrix in NTT domain (3×3 = 9 polynomials)
    // Simplified: deterministic expansion from rho using linear feedback
    reg [11:0] A_hat [0:8][0:255];  // A_hat[row*3+col]

    // ── PRF/Hash simulation (SHAKE-256 placeholder) ───────────────────────────
    // In hardware: instantiate a SHAKE-256/SHA3 core
    // Here: deterministic expansion using LFSR seeded from seed_d
    reg [63:0] prf_state;
    function [11:0] prf_sample;
        input [63:0] state;
        input [7:0]  idx;
        begin
            // Galois LFSR-like PRF (replace with SHAKE in real design)
            prf_sample = (state[11:0] ^ {4'b0, idx}) % Q;
        end
    endfunction

    // ── CBD sampler helper ────────────────────────────────────────────────────
    function [11:0] cbd_sample;
        input [7:0] byte_a, byte_b;  // 4 bits each for eta=2
        reg [2:0] a_sum, b_sum;
        reg signed [3:0] diff;
        begin
            a_sum   = {1'b0, byte_a[1]} + {1'b0, byte_a[0]};
            b_sum   = {1'b0, byte_b[1]} + {1'b0, byte_b[0]};
            diff    = {1'b0, a_sum} - {1'b0, b_sum};
            cbd_sample = (diff < 0) ? (Q + diff) : diff[11:0];
        end
    endfunction

    // ── FSM ──────────────────────────────────────────────────────────────────
    localparam
        S_IDLE     = 4'd0,
        S_HASH     = 4'd1,   // derive rho, sigma from seed_d
        S_EXPAND_A = 4'd2,   // expand A from rho
        S_SAMPLE_S = 4'd3,   // sample s via CBD
        S_SAMPLE_E = 4'd4,   // sample e via CBD
        S_NTT_S    = 4'd5,   // NTT(s)
        S_NTT_E    = 4'd6,   // NTT(e)
        S_COMP_T   = 4'd7,   // t_hat = A*s_hat + e_hat
        S_PACK     = 4'd8,   // pack outputs
        S_DONE     = 4'd9;

    reg [3:0] state;
    reg [1:0] poly_idx;
    reg [1:0] row_idx, col_idx;
    reg [255:0] rho, sigma;
    integer i, j, pi;

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            state     <= S_IDLE;
            done      <= 0;
            ntt_start <= 0;
        end else begin
            ntt_start <= 0;

            case (state)
                S_IDLE: begin
                    done <= 0;
                    if (start) begin
                        poly_idx <= 0;
                        state    <= S_HASH;
                    end
                end

                // Derive rho and sigma (G function = SHA3-512 of seed)
                // Behavioral: split seed_d XOR'd with constants
                S_HASH: begin
                    rho   <= seed_d ^ 256'hA5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5;
                    sigma <= seed_d ^ 256'h5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A;
                    sk_z  <= seed_d ^ 256'hDEADBEEFDEADBEEFDEADBEEFDEADBEEFDEADBEEFDEADBEEFDEADBEEFDEADBEEF;
                    pk_rho<= rho;
                    prf_state <= seed_d[63:0];
                    row_idx <= 0; col_idx <= 0;
                    state   <= S_EXPAND_A;
                end

                // Expand A_hat matrix (k×k = 9 polynomials) from rho
                // Real: SampleNTT using SHAKE-128(rho || j || i)
                S_EXPAND_A: begin
                    for (i = 0; i < 256; i = i + 1) begin
                        A_hat[row_idx*3+col_idx][i] <=
                            (rho[11:0] ^ {4'b0, row_idx, 2'b0, col_idx} ^
                             {4'b0, i[7:0]}) % Q;
                    end
                    if (col_idx == 2) begin
                        col_idx <= 0;
                        if (row_idx == 2) begin
                            row_idx  <= 0;
                            poly_idx <= 0;
                            state    <= S_SAMPLE_S;
                        end else
                            row_idx <= row_idx + 1;
                    end else
                        col_idx <= col_idx + 1;
                end

                // Sample s[0..2] via CBD(eta=2) from PRF(sigma)
                S_SAMPLE_S: begin
                    for (i = 0; i < 256; i = i + 1) begin
                        s[poly_idx][i] <= cbd_sample(
                            sigma[8*(i%32) +: 4] ^ {2'b0, poly_idx, 2'b0},
                            sigma[8*(i%32)+4 +: 4] ^ {3'b0, poly_idx}
                        );
                    end
                    if (poly_idx == 2) begin
                        poly_idx <= 0;
                        state    <= S_SAMPLE_E;
                    end else
                        poly_idx <= poly_idx + 1;
                end

                // Sample e[0..2] via CBD(eta=2)
                S_SAMPLE_E: begin
                    for (i = 0; i < 256; i = i + 1) begin
                        e[poly_idx][i] <= cbd_sample(
                            sigma[8*(i%16)+128 +: 4] ^ {2'b0, poly_idx, 2'b0},
                            sigma[8*(i%16)+132 +: 4] ^ {3'b0, poly_idx}
                        );
                    end
                    if (poly_idx == 2) begin
                        poly_idx <= 0;
                        state    <= S_NTT_S;
                    end else
                        poly_idx <= poly_idx + 1;
                end

                // NTT(s[poly_idx]) → s_hat
                S_NTT_S: begin
                    if (!ntt_start && !ntt_done) begin
                        for (i=0;i<256;i=i+1) ntt_in[i] <= s[poly_idx][i];
                        ntt_start <= 1; ntt_inv <= 0;
                    end else if (ntt_done) begin
                        for (i=0;i<256;i=i+1) s_hat[poly_idx][i] <= ntt_out[i];
                        if (poly_idx == 2) begin
                            poly_idx <= 0; state <= S_NTT_E;
                        end else
                            poly_idx <= poly_idx + 1;
                    end
                end

                // NTT(e[poly_idx]) → e_hat
                S_NTT_E: begin
                    if (!ntt_start && !ntt_done) begin
                        for (i=0;i<256;i=i+1) ntt_in[i] <= e[poly_idx][i];
                        ntt_start <= 1; ntt_inv <= 0;
                    end else if (ntt_done) begin
                        for (i=0;i<256;i=i+1) e_hat[poly_idx][i] <= ntt_out[i];
                        if (poly_idx == 2) begin
                            row_idx <= 0; state <= S_COMP_T;
                        end else
                            poly_idx <= poly_idx + 1;
                    end
                end

                // t_hat[i] = sum_j(A_hat[i][j] * s_hat[j]) + e_hat[i]
                S_COMP_T: begin
                    for (i = 0; i < 256; i = i + 1) begin
                        reg [23:0] acc;
                        acc = 0;
                        for (j = 0; j < 3; j = j + 1)
                            acc = acc + A_hat[row_idx*3+j][i] * s_hat[j][i];
                        t_hat[row_idx][i] <= (acc % Q + e_hat[row_idx][i]) % Q;
                    end
                    if (row_idx == 2) state <= S_PACK;
                    else              row_idx <= row_idx + 1;
                end

                // Pack outputs into flat bit vectors
                S_PACK: begin
                    for (pi = 0; pi < 3; pi = pi + 1) begin
                        for (i = 0; i < 256; i = i + 1) begin
                            pk_t_hat[12*(pi*256+i) +: 12] <= t_hat[pi][i];
                            sk_s_hat[12*(pi*256+i) +: 12] <= s_hat[pi][i];
                        end
                    end
                    pk_rho <= rho;
                    state  <= S_DONE;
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
