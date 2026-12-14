/* GNU ld maps FPC class tables alongside the compiler version record. This gives
   the loader a writable section for relocation and read-only pages afterwards. */
SECTIONS
{
  .data.rel.ro : { *(.fpc.n_version) *(.rodata.n_*) }
}
INSERT BEFORE .dynamic;
