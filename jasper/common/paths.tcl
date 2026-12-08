# Shared path setup for every JasperGold script in this repo.
# Usage:   jg -batch -tcl jasper/<stage>/<script>.tcl   (run from the repo root)
# or set the environment variable AQS_ROOT to the repo root before starting JasperGold.
if {[info exists ::env(AQS_ROOT)]} { set ::AQS_ROOT $::env(AQS_ROOT) } else { set ::AQS_ROOT [pwd] }
set ::AQS_RTL     "$::AQS_ROOT/rtl/ibex/original"
set ::AQS_STUBS   "$::AQS_ROOT/rtl/stubs"
set ::AQS_BIND    "$::AQS_ROOT/assertions/translated"
set ::AQS_TROJANS "$::AQS_ROOT/rtl/ibex/trojaned_security_modules"
set ::AQS_RESULTS "$::AQS_ROOT/results"
set ::AQS_INC     "+incdir+$::AQS_RTL +incdir+$::AQS_STUBS"
