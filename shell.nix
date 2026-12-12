{
  pkgs ? import (fetchTarball "https://github.com/NixOS/nixpkgs/archive/a349d4b3ce421fa2a68b233bf13609665ebf0884.tar.gz") { },
}:
pkgs.mkShellNoCC {
  packages = [ pkgs.playwright-test ];
}
