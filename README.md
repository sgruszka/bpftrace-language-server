# bpftrace language server

Code completion, diagnostics, hover, navigation and formatting for
[bpftrace](https://bpftrace.org), using the
[Language Server Protocol (LSP)](https://microsoft.github.io/language-server-protocol/).

# Installation

## Install from a GitHub release

Prebuilt static binaries for x86_64 and aarch64 Linux are available on the
[release page](https://github.com/sgruszka/bpftrace-language-server/releases).
Download and unpack the archive, then place `bpftrace-language-server` in
`PATH` or configure your editor to run it by its full path.

## Build from source

Build and install from source on Linux. You need Git, a C compiler and linker,
and a recent stable [Rust toolchain](https://rustup.rs/) with Cargo.

```bash
git clone https://github.com/sgruszka/bpftrace-language-server.git
cd bpftrace-language-server
cargo install --path .
```

By default, Cargo installs `bpftrace-language-server` in `$HOME/.cargo/bin`.

# Configuration

Without additional system setup, the LSP server provides parser diagnostics,
basic navigation, and completion. For detailed compiler diagnostics and richer
completion of available probes, probe arguments, and structure fields, configure
access to `bpftrace` and kernel BTF data as described below.

## bpftrace command

The `bpftrace-language-server` invokes `bpftrace` to obtain compiler diagnostics
and information about available probes and their arguments. It uses:

- `bpftrace --dry-run` for diagnostics (`bpftrace -d` for versions older than 0.22).
- `bpftrace -l` to list available probes.
- `bpftrace -l -v` to obtain probe argument information (for `tracepoint`, `rawtracepoint` and `uprobe`).

Depending on the operation, `bpftrace` may require additional Linux capabilities
or root privileges. During startup, the server tries running `bpftrace`
directly, then through non-interactive `sudo -n` if the initial direct
invocation fails. It reuses the first successful method for subsequent commands.

For a non-root user, there are several ways to grant the required privileges:
configure capabilities on the `bpftrace` binary, configure passwordless
`sudo`, or start the server with `run0`, as described below.

### Option 1: Capabilities

Capabilities can be set on the system `bpftrace` binary or on a local copy.
Using a separate, user-owned copy avoids granting privileges to the
system-wide `bpftrace` binary.

```bash
cp "$(command -v bpftrace)" "$HOME/my_bpftrace"
sudo setcap cap_dac_read_search,cap_dac_override,cap_sys_admin+ep "$HOME/my_bpftrace"
```

Verify that the local copy runs without errors:

```bash
cd $HOME
./my_bpftrace --info
./my_bpftrace -l | head
```

This capability setup is known to work with bpftrace 0.25 and later.

See the [client configuration](#using-custom-command) section to configure
`bpftrace-language-server` to use the local copy.

**Note:** bpftrace binaries from [GitHub releases](https://github.com/bpftrace/bpftrace/releases)
are AppImages. Capabilities set with `setcap` on an AppImage do not propagate to
the bpftrace process. Use a distribution package, build bpftrace from source, or
use one of the privilege options below.

### Option 2: sudo

Determine the username and `bpftrace` path:
```bash
$ whoami
thisuser

$ which bpftrace
/usr/bin/bpftrace
```

Create a dedicated sudoers configuration:
```bash
sudo visudo -f /etc/sudoers.d/bpftrace
```

Add the following entry, substituting the values obtained above:
```sudo
thisuser ALL=(root) NOPASSWD: /usr/bin/bpftrace
```

Verify that `bpftrace` can be invoked through non-interactive `sudo`:
```bash
sudo -n bpftrace --info
sudo -n bpftrace -l | head
```

### Option 3: run0
If `systemd` and `polkit` are available, the server can be invoked through
`run0`. Authentication is performed before server starts (you will be prompted
for password).

Configuring `run0` in Neovim (see below for full config):
```lua
vim.lsp.config['bpftrace-language-server'] = {
  cmd = { 'run0', 'bpftrace-language-server' },
  ...
}
```


## Kernel

`bpftrace-language-server` uses [BTF](https://docs.kernel.org/bpf/btf.html) (BPF Type Format)
for argument and return types in kernel probes (`fentry`, `fexit`, `kprobe`,
and `kretprobe`). BTF also enables completion and hover information for
structure and union fields.

Most Linux distributions enable BTF support by default. Check whether BTF is available:
```bash
ls /sys/kernel/btf/
```
If the directory does not exist or is empty, consider rebuilding the kernel with the following options enabled:
```
CONFIG_DEBUG_INFO_BTF=y
CONFIG_DEBUG_INFO_BTF_MODULES=y
```
## Client

### Neovim LSP configuration
If the bpftrace filetype is recognized (if not, see below), register the language server in Neovim `init.lua`. Ensure `bpftrace-language-server` is in `PATH`, or specify its full path. See [documentation]( https://neovim.io/doc/user/lsp.html) for details.

```lua
-- LSP config for bpftrace-language-server
vim.lsp.config['bpftrace-language-server'] = {
  -- Command and arguments to start the server
  cmd = { '/PATH/TO/bpftrace-language-server/target/debug/bpftrace-language-server' },
  -- Workspace root for references in unopened scripts (when using imports)
  root_dir = vim.fn.getcwd(),
  -- Filetypes to automatically attach to
  filetypes = { 'bpftrace' },
}
-- Enable the server
vim.lsp.enable("bpftrace-language-server")
```
#### Using custom command
If `bpftrace` is not available in `PATH`, or a custom build is required, specify its path with the
`--cmd` option.

For example:
```lua
local home = vim.env.HOME

vim.lsp.config['bpftrace-language-server'] = {
  cmd = { home .. '/Github/bpftrace-language-server/target/debug/bpftrace-language-server',
          '--cmd',
          home .. '/Github/bpftrace/build/src/bpftrace'
  },
  filetypes = { 'bpftrace' },
}
vim.lsp.enable("bpftrace-language-server")
```

#### Neovim filetype detection
Neovim v0.12 and later includes built-in filetype detection for bpftrace.

For older versions, add the following to your `init.lua`:
```lua
vim.filetype.add({
  extension = {
    bt = "bpftrace"
  },
  pattern = {
    [".*"] = {
      function(path, bufnr)
        local first_line = vim.api.nvim_buf_get_lines(bufnr, 0, 1, false)[1] or ''
        if vim.regex([[^#!.*bpftrace]]):match_str(first_line) ~= nil then
          return "bpftrace"
        end
      end,
      { priority = -math.huge }
    }
  }
})
```

Verify the filetype in Neovim after opening `bpftrace` file:
```
:set filetype?
```
It should report:
```
filetype=bpftrace
```

### VS Code LSP configuration

Install the following extensions:

- [vscode-lspconfig](https://marketplace.visualstudio.com/items?itemName=whtsht.vscode-lspconfig)
  to connect VS Code to `bpftrace-language-server`.
- [bpftrace](https://marketplace.visualstudio.com/items?itemName=bpfdeploy.bpftrace)
  by bpfdeploy-io for `.bt` filetype detection and syntax highlighting.

Add the following to your workspace's `.vscode/settings.json`. Ensure
`bpftrace-language-server` is in `PATH`, or replace it with the full path to the executable.

```json
{
  "vscode-lspconfig.serverConfigurations": [
    {
      "name": "bpftrace-language-server",
      "document_selector": [
        { "language": "bpftrace" }
      ],
      "command": ["bpftrace-language-server"]
    }
  ]
}
```

For a custom `bpftrace` executable, append `"--cmd", "/path/to/bpftrace"` to
the `command` array.

Run **Developer: Reload Window** from the Command Palette, then open a `.bt`
file. The language mode in the status bar should be **bpftrace**.

#### Troubleshooting

If the server does not start or `.bt` files are not recognized, open the
Extensions view (`Ctrl+Shift+X`) and check that both **vscode-lspconfig** and
**bpftrace** are installed and enabled for the current workspace. Extensions
can be disabled globally or for an individual workspace. Use each extension's
gear menu to select **Enable** or **Enable (Workspace)** as appropriate, then
reload the window. See [VS Code's extension management documentation](https://code.visualstudio.com/docs/configure/extensions/extension-marketplace#enable-an-extension)
for details.

### Zed LSP configuration

Install the [zed-bpftrace](https://github.com/sgruszka/zed-bpftrace) extension
for syntax highlighting, filetype detection and language server integration.

Install `bpftrace-language-server` as described in the [Installation](#installation)
section and ensure it is in `PATH`. To install the extension from source,
install Rust via [rustup](https://rustup.rs/) and clone the repository.

```bash
git clone https://github.com/sgruszka/zed-bpftrace.git
```

In the Zed Command Palette (`Ctrl+Shift+P`), run **zed: install dev extension**
and select the cloned `zed-bpftrace` directory. See Zed's
[local extension development documentation](https://zed.dev/docs/extensions/developing-extensions#developing-an-extension-locally)
for build requirements.

Open a `.bt` file. Zed should detect the `bpftrace` language and start
`bpftrace-language-server` automatically.

If the server does not start, run **zed: open log** from the Command Palette
to check for errors.
