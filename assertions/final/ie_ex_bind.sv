// ie_ex_bind.sv
// Instruction Execution, NS31A group 3 (properties 5-10), translated by hand.
//
// NS31A source (assertion_dataset/01_instruction_execution.csv, group "5-10"):
//   "ALU flag which influences the control flow should be set correctly for
//    branch instructions: beq, bne, blt, bge, bltu, bgeu."
//   InstValid && PipeReady && beqOpcode && beqFunct3 && Src1Data == Src2Data
//     |-> equalFlag        (one property per branch type, six in total)
//
// Why ibex_ex_block: ibex_id_stage cannot see the branch comparison (ibex_alu
// computes it inside ibex_ex_block), so a translation bound to ibex_id_stage can
// only check structural side conditions (assertions/translated/ie_bind.sv,
// ie_SEC_3_taken ... ie_SEC_3_jump_opcode). This single assertion checks the
// actual flag for all six branch types.
//
// Ibex mapping (rtl/ibex/original):
//   ibex_ex_block.sv:92   assign branch_decision_o = alu_cmp_result;
//   ibex_ex_block.sv:116+ ibex_alu ... .operator_i(alu_operator_i),
//                         .operand_a_i(alu_operand_a_i), .operand_b_i(alu_operand_b_i),
//                         .multdiv_sel_i(multdiv_sel), .comparison_result_o(alu_cmp_result)
//   ibex_ex_block.sv:77   multdiv_sel = mult_sel_i | div_sel_i  (default RV32M = RV32MFast)
//   ibex_alu.sv:86,98     while multdiv_sel_i = 1 the adder takes the multiply/divide
//                         operands, so the comparison only means something when no
//                         multiply/divide is selected. The full core never issues a
//                         branch together with mult/div, but at module level these
//                         inputs are free, so the antecedent excludes them.
//   NS31A beqOpcode/beqFunct3 -> alu_operator_i (the decoder maps BEQ..BGEU to
//                         ALU_EQ..ALU_GEU); Src1Data/Src2Data -> alu_operand_a_i/b_i;
//                         equalFlag (and the other five flags) -> branch_decision_o.
//   InstValid/PipeReady:  ibex_ex_block has no instruction-valid input. The ALU
//                         result is combinational, so the check applies in every cycle
//                         that selects a branch comparison (stronger than the NS31A form).
//
// Proven and non-vacuous on the clean RTL (the TES clean run of ie_ex,
// jasper/tes/generated/clean/ie_ex/clean__ie_ex__clean.tcl).

module ibex_ex_block_assertions
  import ibex_pkg::*;
(
  input logic              clk_i,
  input logic              rst_ni,
  input ibex_pkg::alu_op_e alu_operator_i,
  input logic [31:0]       alu_operand_a_i,
  input logic [31:0]       alu_operand_b_i,
  input logic              mult_sel_i,
  input logic              div_sel_i,
  input logic              branch_decision_o
);

  // Expected branch decision, written from the RISC-V spec of BEQ, BNE, BLT,
  // BGE, BLTU and BGEU.
  logic is_branch_cmp;
  logic expected_decision;

  always_comb begin
    is_branch_cmp     = 1'b1;
    expected_decision = 1'b0;
    unique case (alu_operator_i)
      ALU_EQ:  expected_decision = (alu_operand_a_i == alu_operand_b_i);
      ALU_NE:  expected_decision = (alu_operand_a_i != alu_operand_b_i);
      ALU_LT:  expected_decision = ($signed(alu_operand_a_i) <  $signed(alu_operand_b_i));
      ALU_GE:  expected_decision = ($signed(alu_operand_a_i) >= $signed(alu_operand_b_i));
      ALU_LTU: expected_decision = (alu_operand_a_i <  alu_operand_b_i);
      ALU_GEU: expected_decision = (alu_operand_a_i >= alu_operand_b_i);
      default: is_branch_cmp     = 1'b0;
    endcase
  end

  // Group 3: the control-flow flag must be correct for every branch type.
  property ie_SEC_3;
    @(posedge clk_i) disable iff (!rst_ni)
    (is_branch_cmp && !mult_sel_i && !div_sel_i) |->
      (branch_decision_o == expected_decision);
  endproperty
  assert property (ie_SEC_3);

  // Non-vacuity witnesses: BEQ and BLT taken, BGEU not taken. They are covers,
  // not part of the 68 assertions, and show that the antecedent can fire.
  cover property (@(posedge clk_i) disable iff (!rst_ni)
    alu_operator_i == ALU_EQ  && !mult_sel_i && !div_sel_i && branch_decision_o);
  cover property (@(posedge clk_i) disable iff (!rst_ni)
    alu_operator_i == ALU_LT  && !mult_sel_i && !div_sel_i && branch_decision_o);
  cover property (@(posedge clk_i) disable iff (!rst_ni)
    alu_operator_i == ALU_GEU && !mult_sel_i && !div_sel_i && !branch_decision_o);

endmodule

bind ibex_ex_block ibex_ex_block_assertions u_ie_ex_assert (.*);
