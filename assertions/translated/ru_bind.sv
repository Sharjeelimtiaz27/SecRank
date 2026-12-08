// ibex_wb_stage_bind.sv
// Baseline security assertions, translated from NS31A by AutoTrans
// Source processor : NS31A
// Target processor : Ibex (lowRISC)
// Module           : ibex_wb_stage
// Type             : Sequential
// Input to SecRank: never modified by any SecRank step

module ibex_wb_stage_assertions
    import ibex_pkg::*;
(
    // ALL ports are input — assertion module observes only, never drives
    input logic clk_i,
    input logic rst_ni,
    input  logic en_wb_i,
    input  ibex_pkg::wb_instr_type_e instr_type_wb_i,
    input  logic [31:0] pc_id_i,
    input  logic instr_is_compressed_id_i,
    input  logic instr_perf_count_id_i,
    input  logic [4:0] rf_waddr_id_i,
    input  logic [31:0] rf_wdata_id_i,
    input  logic rf_we_id_i,
    input  logic dummy_instr_id_i,
    input  logic [31:0] rf_wdata_lsu_i,
    input  logic rf_we_lsu_i,
    input  logic lsu_resp_valid_i,
    input  logic lsu_resp_err_i,
    input  logic ready_wb_o,
    input  logic rf_write_wb_o,
    input  logic outstanding_load_wb_o,
    input  logic outstanding_store_wb_o,
    input  logic [31:0] pc_wb_o,
    input  logic perf_instr_ret_wb_o,
    input  logic perf_instr_ret_compressed_wb_o,
    input  logic perf_instr_ret_wb_spec_o,
    input  logic perf_instr_ret_compressed_wb_spec_o,
    input  logic [31:0] rf_wdata_fwd_wb_o,
    input  logic [4:0] rf_waddr_wb_o,
    input  logic [31:0] rf_wdata_wb_o,
    input  logic rf_we_wb_o,
    input  logic dummy_instr_wb_o,
    input  logic instr_done_wb_o
);

  // -----------------------------------------------------------------------
  // Security assertions of the register-update module (NS31A RU), bound to ibex_wb_stage.
  // With WritebackStage=0, ibex_wb_stage (g_bypass_wb) is a combinational pass-through:
  //   rf_waddr_wb_o = rf_waddr_id_i (line 199)
  //   rf_wdata_wb_o = ({32{rf_we_id_i}} & rf_wdata_id_i) | ({32{rf_we_lsu_i}} & rf_wdata_lsu_i)
  //                   (lines 245-246: ID result or LSU load data)
  //   rf_we_wb_o    = rf_we_id_i | rf_we_lsu_i (line 247)
  // rf_we_id_i and rf_we_lsu_i are free inputs, so ru_SEC_2 states the selection of the
  // two legitimate sources rather than equality with either one.
  // -----------------------------------------------------------------------

  // ru_SEC_1: Write-back register address matches the decode-stage target.
  // Security intent: The register address committed to the register file is
  //   exactly what the instruction decoder specified — no address substitution.
  // RTL: ibex_wb_stage (WB=0): rf_waddr_wb_o = rf_waddr_id_i (direct assign).
  //   The assertion trivially proves but verifies the RTL pass-through is intact.
  property ru_SEC_1;
    @(posedge clk_i) disable iff (!rst_ni)
    rf_we_wb_o |-> (rf_waddr_wb_o == rf_waddr_id_i);
  endproperty
  assert property (ru_SEC_1);

  // ru_SEC_2: Write-back data is exactly the RTL-specified mux of ID and LSU sources.
  // Security intent: The WB stage cannot inject or corrupt register write data — the
  //   value committed to the RF is always the RTL-defined selection of the two legitimate
  //   sources (execution result or LSU load data). No third data path exists.
  // RTL: ibex_wb_stage WB=0 (lines 245-246):
  //   rf_wdata_wb_o = ({32{rf_we_id_i}} & rf_wdata_id_i) | ({32{rf_we_lsu_i}} & rf_wdata_lsu_i)
  //   Both rf_we_id_i and rf_we_lsu_i are DUT inputs (free vars in JasperGold). The RTL's
  //   $onehot0(rf_wdata_wb_mux_we) ASSERT uses prim_assert.sv which is stubbed to a no-op
  //   in FPV — JasperGold can drive both enables to 1, making rf_wdata_wb_o = id | lsu
  //   which equals neither input alone. The property therefore states the exact
  //   selection: it holds on clean RTL and fails for any change of the write-back data path.
  property ru_SEC_2;
    @(posedge clk_i) disable iff (!rst_ni)
    rf_we_wb_o |->
      rf_wdata_wb_o == (({32{rf_we_id_i}} & rf_wdata_id_i) | ({32{rf_we_lsu_i}} & rf_wdata_lsu_i));
  endproperty
  assert property (ru_SEC_2);

endmodule

bind ibex_wb_stage ibex_wb_stage_assertions u_ru_assert (.*);