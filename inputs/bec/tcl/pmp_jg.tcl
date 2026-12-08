clear -all

analyze -sv12 +incdir+/path/to/autotrans/rtl/ibex/original +incdir+/path/to/autotrans/rtl/stubs {/path/to/autotrans/rtl/ibex/original/ibex_pkg.sv}
analyze -sv12 +incdir+/path/to/autotrans/rtl/ibex/original +incdir+/path/to/autotrans/rtl/stubs {/path/to/autotrans/rtl/ibex/original/ibex_pmp.sv}
analyze -sv12 +incdir+/path/to/autotrans/rtl/ibex/original +incdir+/path/to/autotrans/rtl/stubs {/path/to/autotrans/assertions/fpv/pmp_fpv.sv}

elaborate -top ibex_pmp_fpv
clock -none
reset -none

prove -all

report -results -force -file {/path/to/autotrans/results/step1/pmp_fpv_baseline.txt}
catch {report -vacuity -force -file {/path/to/autotrans/results/step1/pmp_vacuity.txt}}
catch {report -cov     -force -file {/path/to/autotrans/results/step1/pmp_cov.txt}}
exit
