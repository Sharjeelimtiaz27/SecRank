// SAPC calibration design (hand-written, not Ibex RTL).
// Used only by jasper/sapc/smoke_sapc.tcl, section 1. Every check on it has a
// known answer, so the smoke run shows, before any real number exists:
//   * the polarity of SPV results (which result word means "path"),
//   * whether SPV is FUNCTIONAL (y_mask_o has a structural path from a_i but
//     no functional one),
//   * what 'stopat' does to SPV paths (m is cut in the smoke script),
//   * whether a cut net and an internal net can be SPV sources,
//   * whether a signal inside a BOUND instance (u_chk.f) can be an SPV
//     destination; the real runs name fail wires this way (u_<m>_fail.fail_<A>),
//   * that cutting a net makes a proven assertion that watches it fail
//     (cal_fpv_cut), and leaves an unrelated one proven (cal_fpv_keep),
//   * that cutting a top-level OUTPUT port reaches the bound checker (cal_fpv_out);
//     most real security signals are output ports,
//   * that cutting the CHECKER's copy of an input (stopat u_chk.c_i) works
//     (cal_fpv_port); the real runs use this for input security signals,
//   * what 'stopat' does on the ports of an ORDINARY (non-bind) sub-instance
//     u_sub, which is how the PMP runs cut u_dut.<port> inside the wrapper
//     ibex_pmp_fpv.  u_sub is wired like u_dut: its inputs come from undriven
//     (free) variables of the parent, its outputs drive parent variables, and
//     the assertions that read them sit in the parent (like a_pmp_SEC_n).
//       cal_fpv_sub_in : stopat u_sub.p_i must change what u_sub sees but NOT
//                        the parent variable d_v (else the DUT and the
//                        assertion would see the same free value: a false
//                        PMP blind spot);
//       cal_fpv_sub_out: stopat u_sub.t_o must reach the parent net t_v.
// Expected answers: metrics/sapc/calib.py (EXPECTED_SPV, EXPECTED_FPV).

module sapc_calib (
  input  logic clk_i,
  input  logic rst_ni,
  input  logic a_i,
  input  logic b_i,
  input  logic c_i,
  output logic y_pos_o,    // a ^ b             : path from a
  output logic y_none_o,   // c                 : no path from a (not even structural)
  output logic y_mask_o,   // a & z_q, z_q == 0 : structural path from a, NO functional path
  output logic y_seq_o,    // a delayed by 1    : path from a (sequential)
  output logic y_cut_o,    // m (= a ^ b)       : m is cut in the smoke -> no path from a
  output logic y_byp_o,    // m | (a & c)       : with m cut, a still reaches it (bypass)
  output logic y_out_o     // b                 : this OUTPUT port is cut in the smoke
);
  logic z_q;
  logic s_q;
  logic m;

  always_ff @(posedge clk_i or negedge rst_ni) begin
    if (!rst_ni) z_q <= 1'b0;
    else         z_q <= 1'b0;          // constant 0 in every reachable state
  end

  always_ff @(posedge clk_i or negedge rst_ni) begin
    if (!rst_ni) s_q <= 1'b0;
    else         s_q <= a_i;
  end

  assign m        = a_i ^ b_i;
  assign y_pos_o  = a_i ^ b_i;
  assign y_none_o = c_i;
  assign y_mask_o = a_i & z_q;
  assign y_seq_o  = s_q;
  assign y_cut_o  = m;
  assign y_byp_o  = m | (a_i & c_i);
  assign y_out_o  = b_i;

  // ordinary sub-instance, wired like u_dut in ibex_pmp_fpv (see the header)
  logic d_v;   // undriven: a free variable, like the PMP wrapper inputs
  logic e_v;   // undriven: a free variable
  logic q_v;   // driven by u_sub.q_o
  logic t_v;   // driven by u_sub.t_o
  sapc_calib_sub u_sub (.p_i(d_v), .r_i(e_v), .q_o(q_v), .t_o(t_v));

  // proven on the clean design; CEX once the sub-instance INPUT port u_sub.p_i is cut
  // (proven would mean the cut also replaced the parent variable d_v)
  cal_fpv_sub_in:  assert property (@(posedge clk_i) disable iff (!rst_ni) q_v == d_v);
  // proven on the clean design; CEX once the sub-instance OUTPUT port u_sub.t_o is cut
  cal_fpv_sub_out: assert property (@(posedge clk_i) disable iff (!rst_ni) t_v == e_v);
endmodule

// An ordinary sub-module with two independent channels, so that the two port
// cuts (u_sub.p_i and u_sub.t_o) cannot mask each other.
module sapc_calib_sub (
  input  logic p_i,
  input  logic r_i,
  output logic q_o,
  output logic t_o
);
  assign q_o = p_i;
  assign t_o = r_i;
endmodule

// A checker bound into sapc_calib, like build/checkers/<m>_fail_wires.sv and
// the BEC bind files.
module sapc_calib_chk (
  input logic clk_i,
  input logic rst_ni,
  input logic a_i,
  input logic b_i,
  input logic c_i,
  input logic y_pos_o,
  input logic y_none_o,
  input logic y_cut_o,
  input logic y_out_o
);
  logic f;
  logic g;
  assign f = y_pos_o & a_i;            // SPV: path from a_i
  assign g = b_i;                      // SPV: no path from a_i

  // proven on the clean design; CEX once m is cut (y_cut_o becomes free)
  cal_fpv_cut:  assert property (@(posedge clk_i) disable iff (!rst_ni) y_cut_o == (a_i ^ b_i));
  // proven on the clean design and still proven with m and u_chk.c_i cut
  cal_fpv_keep: assert property (@(posedge clk_i) disable iff (!rst_ni) y_pos_o == (a_i ^ b_i));
  // proven on the clean design; CEX once the top-level OUTPUT port y_out_o is cut
  cal_fpv_out:  assert property (@(posedge clk_i) disable iff (!rst_ni) y_out_o == b_i);
  // proven on the clean design; CEX once the checker's copy u_chk.c_i is cut
  cal_fpv_port: assert property (@(posedge clk_i) disable iff (!rst_ni) y_none_o == c_i);
endmodule

bind sapc_calib sapc_calib_chk u_chk (.*);
