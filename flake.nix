{
  description = "acedia: a full-rust autonomous security desktop with a sober rune ui";
  inputs.nixpkgs.url = "nixpkgs";
  outputs = { nixpkgs, ... }:
    let
      system = "x86_64-linux";
      pkgs = nixpkgs.legacyPackages.${system};
      runtimeLibs = with pkgs; [
        vulkan-loader wayland libxkbcommon libx11 libxcb libxcursor libxi libxrandr libGL
      ];
    in
    {
      devShells.${system}.default = pkgs.mkShell {
        packages = with pkgs; [ rustc cargo rustfmt clippy gcc lld pkg-config git ];
        buildInputs = runtimeLibs;
        LD_LIBRARY_PATH = pkgs.lib.makeLibraryPath runtimeLibs;
        shellHook = ''
          nvidia_icd=/run/opengl-driver/share/vulkan/icd.d/nvidia_icd.json
          if [ -z "''${VK_ICD_FILENAMES:-}" ] && [ -e "$nvidia_icd" ]; then
            export VK_ICD_FILENAMES="$nvidia_icd"
          fi
        '';
      };
    };
}
