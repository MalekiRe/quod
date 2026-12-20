import Lake
open Lake DSL

package spotzk_proofs where
  version := v!"0.1.0"
  moreLeanArgs := #["-DwarningAsError=true", "-DautoImplicit=false"]

@[default_target]
lean_lib SpotZK where
  globs := #[.andSubmodules `SpotZK]
