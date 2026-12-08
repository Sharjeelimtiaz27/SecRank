clear -all

analyze -sv12 +incdir+/path/to/autotrans/rtl/ibex/original +incdir+/path/to/autotrans/rtl/stubs {/path/to/autotrans/rtl/ibex/original/ibex_pkg.sv}
analyze -sv12 +incdir+/path/to/autotrans/rtl/ibex/original +incdir+/path/to/autotrans/rtl/stubs {/path/to/autotrans/rtl/ibex/original/ibex_csr.sv}
analyze -sv12 +incdir+/path/to/autotrans/rtl/ibex/original +incdir+/path/to/autotrans/rtl/stubs {/path/to/autotrans/rtl/ibex/original/ibex_counter.sv}
analyze -sv12 +incdir+/path/to/autotrans/rtl/ibex/original +incdir+/path/to/autotrans/rtl/stubs {/path/to/autotrans/rtl/ibex/original/ibex_cs_registers.sv}
analyze -sv12 +incdir+/path/to/autotrans/rtl/ibex/original +incdir+/path/to/autotrans/rtl/stubs {/path/to/autotrans/assertions/translated/csr_bind.sv}

elaborate -top ibex_cs_registers
clock clk_i
reset -expression {!rst_ni}

prove -all

report -results -force -file {/path/to/autotrans/results/step1/csr_fpv_baseline.txt}
catch {report -vacuity -force -file {/path/to/autotrans/results/step1/csr_vacuity.txt}}
catch {report -cov     -force -file {/path/to/autotrans/results/step1/csr_cov.txt}}
exit
