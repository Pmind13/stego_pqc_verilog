// =============================================================================
// Kyber-768 / ML-KEM NTT (Number Theoretic Transform) Core
// q = 3329, n = 256
// Used for fast polynomial multiplication in R_q = Z_q[x]/(x^256 + 1)
//
// Algorithm: Cooley-Tukey butterfly, bit-reversed input order
// Zetas (twiddle factors) are precomputed and stored in ROM
// =============================================================================
module kyber_ntt (
    input  wire         clk,
    input  wire         rst_n,
    input  wire         start,
    input  wire         inv,          // 0=forward NTT, 1=inverse NTT
    input  wire [11:0]  poly_in  [0:255],  // input polynomial coefficients mod q
    output reg  [11:0]  poly_out [0:255],  // output polynomial
    output reg          done
);

    // Kyber prime q = 3329
    localparam [12:0] Q     = 13'd3329;
    localparam [11:0] N_INV = 12'd3303;  // n^-1 mod q = 3303

    // ── Zeta (twiddle) ROM (256 entries) ─────────────────────────────────────
    // Precomputed: zeta[i] = 17^(bitrev(i)) mod 3329
    reg [11:0] zeta [0:255];
    initial $readmemh("kyber_zetas.hex", zeta);

    // ── Working RAM ──────────────────────────────────────────────────────────
    reg [11:0] a [0:255];
    reg [11:0] b [0:255];

    // ── Montgomery reduction helper ───────────────────────────────────────────
    // Computes a*b mod q using 32-bit arithmetic
    function [11:0] mont_mul;
        input [11:0] x, y;
        reg [23:0] t;
        begin
            t = x * y;
            mont_mul = t % Q;   // behavioral; synthesizer replaces with Barrett
        end
    endfunction

    // ── Barrett/modular add/sub helpers ──────────────────────────────────────
    function [11:0] mod_add;
        input [11:0] x, y;
        reg [12:0] s;
        begin
            s = {1'b0,x} + {1'b0,y};
            mod_add = (s >= Q) ? s - Q : s[11:0];
        end
    endfunction

    function [11:0] mod_sub;
        input [11:0] x, y;
        reg [12:0] s;
        begin
            s = {1'b0,x} - {1'b0,y} + Q;
            mod_sub = (s >= Q) ? s - Q : s[11:0];
        end
    endfunction

    // ── FSM ──────────────────────────────────────────────────────────────────
    localparam S_IDLE   = 3'd0,
               S_LOAD   = 3'd1,
               S_LAYER  = 3'd2,
               S_BUTTER = 3'd3,
               S_WAIT   = 3'd4,
               S_SCALE  = 3'd5,
               S_DONE   = 3'd6;

    reg [2:0]  state;
    reg [7:0]  layer;    // NTT has log2(256)=8 layers
    reg [7:0]  k;        // zeta index
    reg [7:0]  j;        // butterfly index within group
    reg [7:0]  len;      // half-length of current group
    reg [7:0]  start_j;
    reg [7:0]  cnt;      // scale counter

    integer i;

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            state <= S_IDLE;
            done  <= 0;
        end else begin
            case (state)
                // ── Idle ────────────────────────────────────────────────────
                S_IDLE: begin
                    done <= 0;
                    if (start) begin
                        for (i=0;i<256;i=i+1) a[i] <= poly_in[i];
                        layer   <= 0;
                        len     <= 128;   // start with len=128 (layer 0)
                        k       <= 1;
                        j       <= 0;
                        start_j <= 0;
                        state   <= S_LAYER;
                    end
                end

                // ── Setup each NTT layer ─────────────────────────────────────
                S_LAYER: begin
                    if (layer < 8) begin
                        state   <= S_BUTTER;
                        j       <= start_j;
                    end else begin
                        state <= inv ? S_SCALE : S_DONE;
                        cnt   <= 0;
                    end
                end

                // ── Butterfly computation ────────────────────────────────────
                S_BUTTER: begin
                    reg [11:0] t_val;
                    t_val = mont_mul(zeta[k], a[j + len]);
                    b[j]       <= mod_add(a[j], t_val);
                    b[j + len] <= mod_sub(a[j], t_val);

                    if (j < start_j + len - 1) begin
                        j <= j + 1;
                    end else begin
                        // Move to next group
                        if (start_j + 2*len < 256) begin
                            start_j <= start_j + 2*len;
                            k       <= k + 1;
                            j       <= start_j + 2*len;
                        end else begin
                            // Layer complete — copy b→a
                            for (i=0;i<256;i=i+1) a[i] <= b[i];
                            start_j <= 0;
                            len     <= len >> 1;
                            k       <= k + 1;
                            j       <= 0;
                            layer   <= layer + 1;
                            state   <= S_LAYER;
                        end
                    end
                end

                // ── INTT: multiply all coeffs by n^-1 ────────────────────────
                S_SCALE: begin
                    a[cnt] <= mont_mul(a[cnt], N_INV);
                    if (cnt == 255) state <= S_DONE;
                    else            cnt   <= cnt + 1;
                end

                // ── Done ─────────────────────────────────────────────────────
                S_DONE: begin
                    for (i=0;i<256;i=i+1) poly_out[i] <= a[i];
                    done  <= 1;
                    state <= S_IDLE;
                end

                default: state <= S_IDLE;
            endcase
        end
    end
endmodule
