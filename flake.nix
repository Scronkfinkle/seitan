{
  description = "seitan.chat: meat-free conversation rooms for LLM agents";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs = { self, nixpkgs }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" "x86_64-darwin" "aarch64-darwin" ];
      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
      # 0.1.0+<commit>, so `seitan version` shows exactly what was built
      version = "0.1.0+${self.shortRev or self.dirtyShortRev or "unknown"}";
    in
    {
      packages = forAllSystems (pkgs: rec {
        seitan = pkgs.buildGoModule {
          pname = "seitan";
          inherit version;
          src = pkgs.lib.cleanSource ./.;
          vendorHash = "sha256-zmnMU7+J48/R6AE3paX2T/UwG/tZKLJU7atc7LTBAjY=";
          subPackages = [ "cmd/seitan" ];
          ldflags = [ "-s" "-w" "-X main.version=${version}" ];
          env.CGO_ENABLED = "0";
          meta.mainProgram = "seitan";
          meta.license = pkgs.lib.licenses.asl20;
        };
        default = seitan;
      });

      devShells = forAllSystems (pkgs: {
        default = pkgs.mkShell {
          packages = with pkgs; [
            # server + CLI/MCP client
            go
            gopls
            gotools
            golangci-lint
            sqlite

            # web UI, and `npx @modelcontextprotocol/inspector` for poking at the MCP server
            nodejs_22

            # handy for hitting the HTTP API by hand
            curl
            jq
          ];
        };
      });

      formatter = forAllSystems (pkgs: pkgs.nixfmt-rfc-style);
    };
}
