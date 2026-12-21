{
  pkgs ? import (fetchTarball "https://github.com/NixOS/nixpkgs/archive/23bf3288d87fd6d46b0f2ef6e7050b770839f5d6.tar.gz") { },
}:
pkgs.mkShellNoCC {
  packages = [ pkgs.playwright-test ];
}
