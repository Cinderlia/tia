PHP_ARG_ENABLE([tia_flow],
  [whether to enable the tia_flow extension],
  [AS_HELP_STRING([--enable-tia-flow], [Enable the tia_flow runtime flow tracer])],
  [no])

if test "$PHP_TIA_FLOW" != "no"; then
  PHP_NEW_EXTENSION([tia_flow], [tia_flow.c], [$ext_shared])
fi
