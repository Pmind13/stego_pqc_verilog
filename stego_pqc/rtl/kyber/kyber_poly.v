// =============================================================================
// Kyber-768 Polynomial Arithmetic Helpers
// Compress, Decompress, Poly Add, Poly Sub, CBD (Centered Binomial Distribution)
// All operate on 256 coefficients mod q=3329
// =============================================================================

// ── Compress: round(x * 2^d / q) mod 2^d ────────────────────────────────────
module kyber_compress #(
    parameter D = 10  // bits (10 for public key, 4 for ciphertext v)
)(
    input  wire [11:0] x_in  [0:255],
    output wire [D-1:0] x_out [0:255]
);
    localparam [12:0] Q = 13'd3329;
    genvar g;
    generate
        for (g = 0; g < 256; g = g + 1) begin : COMP
            // compress(x) = round(x * 2^D / Q) mod 2^D
            // = ((x << D) + Q/2) / Q mod 2^D
            wire [24:0] t = (({13'b0, x_in[g]} << D) + (Q >> 1)) / Q;
            assign x_out[g] = t[D-1:0];
        end
    endgenerate
endmodule

// ── Decompress: round(x * q / 2^d) ──────────────────────────────────────────
module kyber_decompress #(
    parameter D = 10
)(
    input  wire [D-1:0] x_in  [0:255],
    output wire [11:0]  x_out [0:255]
);
    localparam [12:0] Q = 13'd3329;
    genvar g;
    generate
        for (g = 0; g < 256; g = g + 1) begin : DECOMP
            wire [24:0] t = ({13'b0, x_in[g]} * Q + (1 << (D-1))) >> D;
            assign x_out[g] = t[11:0];
        end
    endgenerate
endmodule

// ── Polynomial Add mod q ─────────────────────────────────────────────────────
module kyber_poly_add (
    input  wire [11:0] a [0:255],
    input  wire [11:0] b [0:255],
    output wire [11:0] c [0:255]
);
    localparam [12:0] Q = 13'd3329;
    genvar g;
    generate
        for (g = 0; g < 256; g = g + 1) begin : ADD
            wire [12:0] s = {1'b0,a[g]} + {1'b0,b[g]};
            assign c[g] = (s >= Q) ? s[11:0] - 12'd3329 : s[11:0];
        end
    endgenerate
endmodule

// ── Polynomial Subtract mod q ────────────────────────────────────────────────
module kyber_poly_sub (
    input  wire [11:0] a [0:255],
    input  wire [11:0] b [0:255],
    output wire [11:0] c [0:255]
);
    localparam [12:0] Q = 13'd3329;
    genvar g;
    generate
        for (g = 0; g < 256; g = g + 1) begin : SUB
            wire [12:0] s = {1'b0,a[g]} + Q - {1'b0,b[g]};
            assign c[g] = (s >= Q) ? s[11:0] - 12'd3329 : s[11:0];
        end
    endgenerate
endmodule

// ── Centered Binomial Distribution CBD(eta=2) sampler ────────────────────────
// Converts 128-bit random seed block into one polynomial
// Each coeff: sum of 2 bits minus sum of 2 bits → range [-2,+2] mod q
module kyber_cbd2 (
    input  wire [255:0] rand_bits,   // 256 bits for 64 coefficients (eta=2 needs 4 bits/coeff)
    output wire [11:0]  poly [0:63]  // 64 coefficients (call 4x for full poly)
);
    localparam [12:0] Q = 13'd3329;
    genvar g;
    generate
        for (g = 0; g < 64; g = g + 1) begin : CBD
            wire [1:0] a_bits = rand_bits[4*g+1 : 4*g];
            wire [1:0] b_bits = rand_bits[4*g+3 : 4*g+2];
            wire [2:0] a_sum  = {1'b0, a_bits[0]} + {1'b0, a_bits[1]};
            wire [2:0] b_sum  = {1'b0, b_bits[0]} + {1'b0, b_bits[1]};
            // coeff = (a_sum - b_sum) mod q
            wire signed [3:0] diff = {1'b0,a_sum} - {1'b0,b_sum};
            assign poly[g] = (diff < 0) ? (Q + diff) : diff[11:0];
        end
    endgenerate
endmodule

// ── NTT-domain pointwise multiplication (A*b in NTT domain) ──────────────────
module kyber_poly_ntt_mul (
    input  wire [11:0] a [0:255],  // already in NTT domain
    input  wire [11:0] b [0:255],  // already in NTT domain
    output wire [11:0] c [0:255]   // NTT(a*b)
);
    localparam [12:0] Q = 13'd3329;
    genvar g;
    generate
        for (g = 0; g < 256; g = g + 1) begin : PMUL
            wire [23:0] t = {12'b0, a[g]} * {12'b0, b[g]};
            assign c[g] = t % Q;  // Barrett reduction synthesized by tool
        end
    endgenerate
endmodule
