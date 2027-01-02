{
  pkgs ? import (fetchTarball "https://github.com/NixOS/nixpkgs/archive/11059ad89cac3bcc4be50a035eeceb52e0545eec.tar.gz") { },
}:
pkgs.mkShellNoCC {
  packages = [ pkgs.playwright-test ];
}
