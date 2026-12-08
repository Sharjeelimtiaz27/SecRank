clear -all

analyze -sv12 +incdir+/path/to/autotrans/rtl/ibex/original +incdir+/path/to/autotrans/rtl/stubs {/path/to/autotrans/rtl/ibex/original/ibex_pkg.sv}
analyze -sv12 +incdir+/path/to/autotrans/rtl/ibex/original +incdir+/path/to/autotrans/rtl/stubs {/path/to/autotrans/rtl/ibex/original/ibex_wb_stage.sv}
analyze -sv12 +incdir+/path/to/autotrans/rtl/ibex/original +incdir+/path/to/autotrans/rtl/stubs {/path/to/autotrans/assertions/translated/ru_bind.sv}

elaborate -top ibex_wb_stage
clock clk_i
reset -expression {!rst_ni}

prove -all

report -results -force -file {/path/to/autotrans/results/step1/ru_fpv_baseline.txt}
catch {report -vacuity -force -file {/path/to/autotrans/results/step1/ru_vacuity.txt}}
catch {report -cov     -force -file {/path/to/autotrans/results/step1/ru_cov.txt}}
exit
