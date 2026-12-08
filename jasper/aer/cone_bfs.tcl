# AER cone extraction: the single-cycle path cone of every baseline assertion.
#
# For an assertion A with referenced signals R (the fan-in of the property):
#   B = backward BFS from R               (what can drive what A checks)
#   F = forward BFS from the seeds of R   (what A's observed signals can reach)
#   cone(A) = B INTERSECT F
# Both walks keep registers but do not expand through them, so the cone stays
# within one clock cycle.  Registers are recognised by the tool (get_flop_info
# succeeds on a flop and raises ENL004 on combinational logic), not by a naming
# convention.
#
# Forward seeds.  A referenced module output is often a pure alias of the
# register that drives it (e.g. assign priv_mode_id_o = priv_lvl_q in
# ibex_cs_registers.sv).  Walking forward from the output itself reaches
# nothing inside the module, so the seeds also contain:
#   (a) the alias chain of every referenced signal: while a signal has exactly
#       one driver, move to that driver (up to ALIAS_DEPTH steps, stopping at a
#       register); a signal with several drivers is real logic and is kept as is;
#   (b) the drivers of a referenced signal that has no fan-out at all.
# Each substitution is logged on an ALIASFIX line.
#
# Output, per logical module m: results/raw/aqrs_aer/$OUTSUB/<m>_cones.txt with
# REFS / FSEED / ALIASFIX / BWD / FWD / CONE lines per assertion and one UNION
# line (the module's injection set).  This script only extracts cones; it runs
# no proof.  The cone files are turned into the AER configuration by
#     python -m metrics.aer.cones_to_json        (reads results/raw/aqrs_aer/cone4)
# which writes config/aer_coi.json and config/aer_cones_per_assertion.json.
#
# Run:  jg -no_gui -tcl jasper/aer/cone_bfs.tcl   (AQS_ROOT = repository root)
# Cost: 10 sessions, cone extraction only.
#
# The procs up to setup_and_run are also embedded in the generated AER runs of
# the refinement assertions (metrics/aqrs_refined/gen.py, metrics/aqrs_gapclose/gen.py).

set ::ALIAS_DEPTH 4
set ::OUTSUB "cone4"

proc bare {s} { return [lindex [split $s .] end] }

proc keep {s} {
  if {[string match {*_assert.*} $s]} { return 0 }
  if {[string match {*_fail.*} $s]}   { return 0 }
  set b [bare $s]
  if {$b eq "clk_i" || $b eq "rst_ni" || $b eq "clk" || $b eq "rst_n"} { return 0 }
  return 1
}

# Register test: the tool decides what a register is; no naming convention.
# `get_flop_info <sig>` succeeds on a flop and raises ENL004 "Unable to find
# flop" on combinational logic (JasperGold 2024.06p002):
#     get_flop_info priv_lvl_q -> {priv_lvl_q clk_i priv_lvl_d rst_ni {} async {...}}
#     get_flop_info csr_wr     -> ERROR (ENL004)
# `get_signal_info -type` is not usable for this: it returns the SystemVerilog
# data type ("logic", "output") for flops and combinational nets alike.
proc is_reg {s} {
  if {[catch {get_flop_info $s}]} { return 0 }
  return 1
}

# one-level neighbours in the requested direction
proc step {s dir} {
  if {$dir eq "back"} {
    if {[catch {get_fanin $s} r]} { return {} }
  } else {
    if {[catch {get_fanout $s} r]} { return {} }
  }
  return $r
}

# Drivers of $s that we are allowed to keep, bare-named and de-duplicated.
proc drivers_of {s} {
  set out {}
  foreach d [step $s back] {
    if {![keep $d]} { continue }
    set db [bare $d]
    if {[lsearch -exact $out $db] < 0} { lappend out $db }
  }
  return $out
}

# Follow a pure alias chain: while $s has exactly ONE driver, move to it.
# Returns every signal met on the way (excluding $s itself).  A register
# terminates the chain: we seed the register, we do not walk past it.
proc alias_chain {s} {
  set out {}
  set cur $s
  for {set i 0} {$i < $::ALIAS_DEPTH} {incr i} {
    if {[is_reg $cur]} { break }
    set d [drivers_of $cur]
    if {[llength $d] != 1} { break }
    set nxt [lindex $d 0]
    if {[lsearch -exact $out $nxt] >= 0} { break }
    lappend out $nxt
    set cur $nxt
  }
  return $out
}

# BFS that KEEPS registers but does not expand THROUGH them.
#
# expand_seed_regs: expand a register that is a depth-0 SEED.  Used by the
# forward walk: walking from a flop's Q to the logic it feeds stays in the same
# cycle (e.g. priv_lvl_q -> illegal_csr_priv, or an FSM *_q state register to
# its decode logic), so a seeded register is expanded once.
# The BACKWARD walk never expands a register: going backward from a referenced
# register would cross its D pin into the previous cycle, which the
# single-cycle rule forbids.
proc bfs {seeds dir {expand_seed_regs 0}} {
  set seen {}
  set frontier {}
  foreach s $seeds { lappend frontier [bare $s] }
  set depth 0
  while {[llength $frontier] && $depth < 12} {
    set next {}
    foreach s $frontier {
      if {[lsearch -exact $seen $s] >= 0} { continue }
      lappend seen $s
      if {[is_reg $s] && !($depth == 0 && $expand_seed_regs)} { continue }
      foreach n [step $s $dir] {
        set nb [bare $n]
        if {![keep $n]} { continue }
        if {[lsearch -exact $seen $nb] < 0} { lappend next $nb }
      }
    }
    set frontier [lsort -unique $next]
    incr depth
  }
  return [lsort -unique $seen]
}

# The property's own refs arrive AS BIND-INSTANCE PORTS
# (u_csr_assert.csr_access_i), so strip the prefix FIRST and only then filter.
proc refs_of {p} {
  if {[catch {get_fanin $p} r]} { return {} }
  set out {}
  foreach s $r {
    set b [bare $s]
    if {$b eq "clk_i" || $b eq "rst_ni" || $b eq "clk" || $b eq "rst_n"} { continue }
    lappend out $b
  }
  return [lsort -unique $out]
}

proc clean_props {props} {
  set out {}
  foreach p $props {
    if {[string match {*_cover*} $p]} { continue }
    if {[string match {*precondition*} $p]} { continue }
    lappend out $p
  }
  return [lsort -unique $out]
}

proc do_module {m props} {
  set fh [open "$::AQS_ROOT/$::OUTDIR/${m}_cones.txt" w]
  set union {}
  foreach p $props {
    set refs [refs_of $p]
    if {![llength $refs]} {
      puts $fh "CONE $m $p 0"
      puts "CONE $m [bare $p] 0 (no refs)"
      continue
    }
    puts $fh "REFS $m $p [llength $refs] $refs"

    # ---- forward seeds ----------------------------------------------------
    set fseed $refs
    set why {}
    foreach s $refs {
      # (a) pure-alias resolution, whatever the fan-out of $s is
      foreach a [alias_chain $s] {
        if {[lsearch -exact $fseed $a] < 0} {
          lappend fseed $a
          lappend why "$s~>$a"
        }
      }
      # (b) a referenced signal with no fan-out at all: seed its drivers
      if {[llength [step $s fwd]] == 0} {
        foreach d [drivers_of $s] {
          if {[lsearch -exact $fseed $d] < 0} {
            lappend fseed $d
            lappend why "$s!>$d"
          }
        }
      }
    }
    set fseed [lsort -unique $fseed]
    puts $fh "FSEED $m $p [llength $fseed] $fseed"
    puts $fh "ALIASFIX $m $p [llength $why] $why"

    # backward from what it touches, forward from the seeded set,
    # both stopping at registers; the overlap is the single-cycle path cone
    set B [bfs $refs back]
    set F [bfs $fseed fwd 1]
    puts $fh "BWD $m $p [llength $B] $B"
    puts $fh "FWD $m $p [llength $F] $F"
    set I {}
    foreach s $B { if {[lsearch -exact $F $s] >= 0} { lappend I $s } }
    set I [lsort -unique $I]
    puts $fh "CONE $m $p [llength $I] $I"
    puts "CONE $m [bare $p] [llength $I] (aliasfix [llength $why])"
    foreach s $I { lappend union $s }
  }
  set union [lsort -unique $union]
  puts $fh "UNION $m [llength $union] $union"
  puts "UNION $m [llength $union]  <-- injection set for this module"
  close $fh
}

proc setup_and_run {m files top seq} {
  clear -all
  source jasper/common/paths.tcl
  set ::OUTDIR "results/raw/aqrs_aer/$::OUTSUB"
  file mkdir "$::AQS_ROOT/$::OUTDIR"
  foreach f $files {
    analyze -sv12 "+incdir+$::AQS_ROOT/rtl/ibex/original" "+incdir+$::AQS_ROOT/rtl/stubs" "$::AQS_ROOT/$f"
  }
  elaborate -top $top
  if {$seq} {
    clock clk_i
    reset -expression {!rst_ni}
  } else {
    clock -none
    reset -none
  }
  if {[catch {get_property_list -include {type assert}} props]} {
    if {[catch {get_property_list} props]} { set props {} }
  }
  set props [clean_props $props]
  puts "PROPS $m [llength $props]"
  if {[catch {do_module $m $props} e]} { puts "MODULE_FAIL $m :: [string range $e 0 220]" }
}

set PKG  rtl/ibex/original/ibex_pkg.sv
set CTRL rtl/ibex/original/ibex_controller.sv
set EXD  {rtl/ibex/original/ibex_alu.sv rtl/ibex/original/ibex_multdiv_fast.sv
          rtl/ibex/original/ibex_multdiv_slow.sv rtl/ibex/original/ibex_ex_block.sv}

setup_and_run csr [concat $PKG rtl/ibex/original/ibex_csr.sv \
    rtl/ibex/original/ibex_counter.sv rtl/ibex/original/ibex_cs_registers.sv \
    assertions/translated/csr_bind.sv] ibex_cs_registers 1

setup_and_run pmp [list $PKG rtl/ibex/original/ibex_pmp.sv \
    assertions/fpv/pmp_fpv.sv] ibex_pmp_fpv 0

setup_and_run cf  [list $PKG $CTRL assertions/translated/cf_bind.sv]  ibex_controller 1
setup_and_run eti [list $PKG $CTRL assertions/translated/eti_bind.sv] ibex_controller 1
setup_and_run do  [list $PKG $CTRL assertions/translated/do_bind.sv]  ibex_controller 1
setup_and_run mt  [list $PKG $CTRL assertions/translated/mt_bind.sv]  ibex_controller 1

setup_and_run ma [list $PKG rtl/ibex/original/ibex_load_store_unit.sv \
    assertions/translated/ma_bind.sv] ibex_load_store_unit 1

setup_and_run ie [concat $PKG $EXD rtl/ibex/original/ibex_decoder.sv $CTRL \
    rtl/ibex/original/ibex_id_stage.sv assertions/final/ie_id_bind.sv] ibex_id_stage 1

setup_and_run ie_ex [concat $PKG $EXD assertions/final/ie_ex_bind.sv] ibex_ex_block 1

setup_and_run ru [list $PKG rtl/ibex/original/ibex_wb_stage.sv \
    assertions/translated/ru_bind.sv] ibex_wb_stage 1

puts "CONE_BFS_V2_DONE"
exit
