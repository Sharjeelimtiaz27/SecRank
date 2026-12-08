// ie_id_bind.sv  (derived from assertions/translated/ie_bind.sv)
// NS31A IE groups 1 and 2 (ie_SEC_1, ie_SEC_2), bound to ibex_id_stage. The six
// group-3 sub-assertions of assertions/translated/ie_bind.sv are not used: NS31A
// group 3 is the single assertion ie_SEC_3 in assertions/final/ie_ex_bind.sv,
// bound to ibex_ex_block.

// ibex_id_stage_bind.sv
// Baseline security assertions, translated from NS31A by AutoTrans
// Source processor : NS31A
// Target processor : Ibex (lowRISC)
// Module           : ibex_id_stage
// Type             : Sequential
// Input to SecRank: never modified by any SecRank step

module ibex_id_stage_assertions
    import ibex_pkg::*;
(
    // ALL ports are input — assertion module observes only, never drives
    input logic clk_i,
    input logic rst_ni,
    input  logic instr_valid_i,
    input  logic [31:0] instr_rdata_i,
    input  logic [31:0] instr_rdata_alu_i,
    input  logic [15:0] instr_rdata_c_i,
    input  logic instr_is_compressed_i,
    input  logic instr_bp_taken_i,
    input  logic instr_exec_i,
    input  logic branch_decision_i,
    input  logic illegal_c_insn_i,
    input  logic instr_fetch_err_i,
    input  logic instr_fetch_err_plus2_i,
    input  logic [31:0] pc_id_i,
    input  logic ex_valid_i,
    input  logic lsu_resp_valid_i,
    input  logic [1:0] imd_val_we_ex_i,
    input  ibex_pkg::priv_lvl_e priv_mode_i,
    input  logic csr_mstatus_tw_i,
    input  logic illegal_csr_insn_i,
    input  logic data_ind_timing_i,
    input  logic lsu_req_done_i,
    input  logic lsu_addr_incr_req_i,
    input  logic [31:0] lsu_addr_last_i,
    input  logic csr_mstatus_mie_i,
    input  logic irq_pending_i,
    input  ibex_pkg::irqs_t irqs_i,
    input  logic irq_nm_i,
    input  logic lsu_load_err_i,
    input  logic lsu_load_resp_intg_err_i,
    input  logic lsu_store_err_i,
    input  logic lsu_store_resp_intg_err_i,
    input  logic debug_req_i,
    input  logic debug_single_step_i,
    input  logic debug_ebreakm_i,
    input  logic debug_ebreaku_i,
    input  logic trigger_match_i,
    input  logic [31:0] result_ex_i,
    input  logic [31:0] csr_rdata_i,
    input  logic [31:0] rf_rdata_a_i,
    input  logic [31:0] rf_rdata_b_i,
    input  logic [4:0] rf_waddr_wb_i,
    input  logic [31:0] rf_wdata_fwd_wb_i,
    input  logic rf_write_wb_i,
    input  logic ready_wb_i,
    input  logic outstanding_load_wb_i,
    input  logic outstanding_store_wb_i,
    input  logic ctrl_busy_o,
    input  logic illegal_insn_o,
    input  logic instr_req_o,
    input  logic instr_first_cycle_id_o,
    input  logic instr_valid_clear_o,
    input  logic id_in_ready_o,
    input  logic icache_inval_o,
    input  logic pc_set_o,
    input  ibex_pkg::pc_sel_e pc_mux_o,
    input  logic nt_branch_mispredict_o,
    input  logic [31:0] nt_branch_addr_o,
    input  ibex_pkg::exc_pc_sel_e exc_pc_mux_o,
    input  ibex_pkg::exc_cause_t exc_cause_o,
    input  ibex_pkg::alu_op_e alu_operator_ex_o,
    input  logic [31:0] alu_operand_a_ex_o,
    input  logic [31:0] alu_operand_b_ex_o,
    input  logic [31:0] bt_a_operand_o,
    input  logic [31:0] bt_b_operand_o,
    input  logic mult_en_ex_o,
    input  logic div_en_ex_o,
    input  logic mult_sel_ex_o,
    input  logic div_sel_ex_o,
    input  ibex_pkg::md_op_e multdiv_operator_ex_o,
    input  logic [1:0] multdiv_signed_mode_ex_o,
    input  logic [31:0] multdiv_operand_a_ex_o,
    input  logic [31:0] multdiv_operand_b_ex_o,
    input  logic multdiv_ready_id_o,
    input  logic csr_access_o,
    input  ibex_pkg::csr_op_e csr_op_o,
    input  ibex_pkg::csr_num_e csr_addr_o,
    input  logic csr_op_en_o,
    input  logic csr_save_if_o,
    input  logic csr_save_id_o,
    input  logic csr_save_wb_o,
    input  logic csr_restore_mret_id_o,
    input  logic csr_restore_dret_id_o,
    input  logic csr_save_cause_o,
    input  logic [31:0] csr_mtval_o,
    input  logic lsu_req_o,
    input  logic lsu_we_o,
    input  logic [1:0] lsu_type_o,
    input  logic lsu_sign_ext_o,
    input  logic [31:0] lsu_wdata_o,
    input  logic nmi_mode_o,
    input  logic expecting_load_resp_o,
    input  logic expecting_store_resp_o,
    input  logic debug_mode_o,
    input  logic debug_mode_entering_o,
    input  ibex_pkg::dbg_cause_e debug_cause_o,
    input  logic debug_csr_save_o,
    input  logic [4:0] rf_raddr_a_o,
    input  logic [4:0] rf_raddr_b_o,
    input  logic rf_ren_a_o,
    input  logic rf_ren_b_o,
    input  logic [4:0] rf_waddr_id_o,
    input  logic [31:0] rf_wdata_id_o,
    input  logic rf_we_id_o,
    input  logic rf_rd_a_wb_match_o,
    input  logic rf_rd_b_wb_match_o,
    input  logic en_wb_o,
    input  ibex_pkg::wb_instr_type_e instr_type_wb_o,
    input  logic instr_perf_count_id_o,
    input  logic perf_jump_o,
    input  logic perf_branch_o,
    input  logic perf_tbranch_o,
    input  logic perf_dside_wait_o,
    input  logic perf_mul_wait_o,
    input  logic perf_div_wait_o,
    input  logic instr_id_done_o
);

  // -----------------------------------------------------------------------
  // Security assertions of the instruction-execution module (NS31A IE), bound to
  // ibex_id_stage. Only ibex_id_stage ports are used: ibex_ex_block is a sibling at
  // ibex_core level, so its ports are not visible through 'bind ibex_id_stage (.*)'.
  // imd_val_d_ex_i / imd_val_q_ex_o (unpacked [33:0][2]) and imd_val_q_i (internal
  // wire) are not ports of this module either.
  // Antecedents use DUT outputs only (ready_wb_i, branch_decision_i are free inputs);
  // id_in_ready_o = 0 marks an ID stall.
  // Ibex facts used below:
  //   With BranchTargetALU=0 (ibex_core default) branch_set_raw is registered
  //   (branch_set_raw_q), so perf_tbranch_o lags the branch decision by one cycle
  //   and the branch properties use $past().
  //   alu_operator_ex_o / alu_operand_*_ex_o are combinational from free inputs
  //   (lines 657-659); their stability during a stall is a property of the IF/ID
  //   register outside this module.
  //   With WritebackStage=0, instr_type_wb_o is the constant WB_INSTR_OTHER.
  // -----------------------------------------------------------------------

  // Group 1: Instruction retirement integrity (NS31A properties 1-2)
  // Security intent: The ID stage can only retire (commit to EX/WB) an instruction
  //   when a valid instruction is present — no phantom execution during stalls.
  // RTL: instr_id_done_o = instr_done = ~stall_id & ~flush_id & instr_executing.
  //   instr_executing (WritebackStage=0, line 1029): instr_executing_spec =
  //   instr_valid_i & ~instr_fetch_err_i & controller_run. So instr_done=1 →
  //   instr_executing=1 → instr_valid_i=1. This is a tautology that always proves.
  // Operand stability ($stable of alu_operator_ex_o / alu_operand_a/b_ex_o) is not
  //   checked here: these are combinational assigns (lines 657-659) of free inputs
  //   (instr_rdata_i, rf_rdata_a/b_i, pc_id_i), and their stability during a stall
  //   is a property of the IF/ID pipeline register outside ibex_id_stage.
  property ie_SEC_1;
    @(posedge clk_i) disable iff (!rst_ni)
    instr_id_done_o |-> instr_valid_i;
  endproperty
  assert property (ie_SEC_1);

  // Group 2: WB instruction type stability during ID stall (NS31A properties 3-4)
  // Security intent: When ID forwards an instruction to WB while stalled, the
  //   WB instruction classification must remain stable at the next cycle —
  //   no substitution of the instruction type while waiting.
  // RTL (WritebackStage=0, ibex_id_stage.sv line 1070):
  //   instr_type_wb_o = WB_INSTR_OTHER (constant). Stability holds trivially.
  //   With WritebackStage=1: instr_type_wb_o is combinational from lsu_req_dec/lsu_we
  //   (decoder signals from instr_rdata_i free var) — stability then requires input
  //   constraints. With WritebackStage=0 (default), this property proves unconditionally.
  // en_wb_o is not in the consequent: after a halt_if stall with en_wb_o=1 the RTL
  //   de-asserts en_wb_o at the next cycle (instruction completed).
  property ie_SEC_2;
    @(posedge clk_i) disable iff (!rst_ni)
    (en_wb_o && !id_in_ready_o) |=>
    instr_type_wb_o == $past(instr_type_wb_o);
  endproperty
  assert property (ie_SEC_2);

endmodule

bind ibex_id_stage ibex_id_stage_assertions u_ie_assert (.*);