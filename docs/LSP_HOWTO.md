# Flowscope Language Server Protocol (LSP) Daemon — How-To Guide

The **Flowscope LSP Daemon** (`flowscope lsp`) provides real-time, sub-15ms Static Application Security Testing (SAST) linting directly inside your code editor as you type. It runs continuously over standard input/output (stdio) using standard JSON-RPC 2.0 / LSP 3.17 framing, analyzing active in-memory document buffers with zero disk writes.

---

## 🚀 Key Capabilities

- **Sub-15ms Keystroke Taint Analysis**: Re-evaluates intra- and inter-procedural taint flow on `textDocument/didOpen` and `textDocument/didChange` events.
- **Polyglot Coverage**: Real-time vulnerability detection for Python, JavaScript, TypeScript, and Go.
- **Multi-Hop Trace Provenance**: Diagnostic tooltips display detailed `relatedInformation` steps from taint source to vulnerable sink.
- **One-Click Quick-Fix Suppressions**: Code actions automatically insert `# flowscope: ignore[CWE-XXX]` or `// flowscope: ignore[CWE-XXX]` comments above flagged lines.

---

## 🛠️ CLI Daemon Usage

You can start the daemon manually or let your editor manage its lifecycle:

```bash
# Launch daemon over stdio (reads JSON-RPC from stdin, writes to stdout)
flowscope lsp

# Launch daemon with custom framework model packs
flowscope lsp --models-dir ./custom-models/
```

---

## 💻 Editor Setup Guides

### 1. Cursor & Visual Studio Code

Flowscope provides a dedicated extension in [`editors/cursor-vscode`](../editors/cursor-vscode).

#### Installation
1. Ensure the `flowscope` binary is installed and in your `$PATH`:
   ```bash
   curl -sSL https://raw.githubusercontent.com/bsommers/flowscope/master/scripts/install.sh | bash
   ```
2. Build or link the extension:
   ```bash
   cd editors/cursor-vscode
   npm install
   npm run compile
   ```
3. To package into a `.vsix` file for installation:
   ```bash
   npx @vscode/vsce package
   code --install-extension flowscope-vscode-0.4.0.vsix
   # Or for Cursor:
   cursor --install-extension flowscope-vscode-0.4.0.vsix
   ```

#### Configuration (`settings.json`)
```json
{
  "flowscope.executablePath": "flowscope",
  "flowscope.modelsDir": null,
  "flowscope.enableTraceDecorations": true
}
```

#### Available Commands
- `Flowscope: Restart Language Server`: Reboots the running background daemon.
- `Flowscope: Run Full Workspace Security Scan`: Triggers a comprehensive terminal workspace scan.

---

### 2. Neovim (`nvim-lspconfig`)

Add the custom server definition to your `init.lua` (or `after/plugin/lsp.lua`):

```lua
local lspconfig = require('lspconfig')
local configs = require('lspconfig.configs')

-- 1. Define Flowscope Language Server if not already registered
if not configs.flowscope then
  configs.flowscope = {
    default_config = {
      cmd = { 'flowscope', 'lsp' },
      filetypes = { 'python', 'javascript', 'typescript', 'javascriptreact', 'typescriptreact', 'go' },
      root_dir = lspconfig.util.root_pattern('.git', 'flowscope.yaml', 'pyproject.toml', 'package.json', 'go.mod'),
      settings = {},
    },
  }
end

-- 2. Setup Flowscope with keybindings
lspconfig.flowscope.setup{
  on_attach = function(client, bufnr)
    local opts = { noremap = true, silent = true, buffer = bufnr }
    -- Quick-fix / suppress vulnerability
    vim.keymap.set('n', '<leader>ca', vim.lsp.buf.code_action, opts)
    -- Navigate security diagnostics
    vim.keymap.set('n', '[d', vim.diagnostic.goto_prev, opts)
    vim.keymap.set('n', ']d', vim.diagnostic.goto_next, opts)
    -- Hover / inspect taint trace details
    vim.keymap.set('n', 'K', vim.lsp.buf.hover, opts)
  end
}
```

---

### 3. Zed Editor

Add the following to your `~/.config/zed/settings.json`:

```json
{
  "lsp": {
    "flowscope": {
      "binary": {
        "path": "flowscope",
        "arguments": ["lsp"]
      }
    }
  },
  "languages": {
    "Python": {
      "language_servers": ["flowscope", "..."]
    },
    "TypeScript": {
      "language_servers": ["flowscope", "..."]
    },
    "JavaScript": {
      "language_servers": ["flowscope", "..."]
    },
    "Go": {
      "language_servers": ["flowscope", "..."]
    }
  }
}
```

---

### 4. Helix Editor

Add to `~/.config/helix/languages.toml`:

```toml
[language-server.flowscope]
command = "flowscope"
args = ["lsp"]

[[language]]
name = "python"
language-servers = [ "flowscope", "pyright" ]

[[language]]
name = "typescript"
language-servers = [ "flowscope", "typescript-language-server" ]

[[language]]
name = "javascript"
language-servers = [ "flowscope", "typescript-language-server" ]

[[language]]
name = "go"
language-servers = [ "flowscope", "gopls" ]
```

---

### 5. Emacs (`eglot` or `lsp-mode`)

#### `eglot` (Built-in on Emacs 29+)
Add to your `init.el`:

```elisp
(with-eval-after-load 'eglot
  (add-to-list 'eglot-server-programs
               '(((python-mode python-ts-mode js-mode typescript-mode go-mode)
                 . ("flowscope" "lsp")))))
```

#### `lsp-mode`
```elisp
(with-eval-after-load 'lsp-mode
  (lsp-register-client
   (make-lsp-client :new-connection (lsp-stdio-connection '("flowscope" "lsp"))
                    :major-modes '(python-mode python-ts-mode js-mode typescript-mode go-mode)
                    :server-id 'flowscope)))
```

---

## 🔍 Diagnostic Codes & Quick-Fixes

When Flowscope detects a vulnerability, it publishes standard LSP diagnostics:

- **Severity**: `1` (`Error`)
- **Code**: `CWE-XXX` (e.g. `CWE-078`, `CWE-089`, `CWE-022`)
- **Source**: `flowscope`
- **Related Information**: List of intermediate propagation hops from origin to sink.

### Suppressing Warnings
Trigger your editor's **Code Action** shortcut (e.g. `Cmd + .` or `Ctrl + .` in VS Code / Cursor, `<leader>ca` in Neovim) to insert an inline suppression comment:

```python
# Before
os.system(untrusted_cmd)

# After applying quick-fix
# flowscope: ignore[CWE-078]
os.system(untrusted_cmd)
```

---

## 🐛 Troubleshooting & Debugging

- **Enable verbose Rust backtraces**:
  Set `RUST_BACKTRACE=1` in your editor's server configuration environment.
- **Check server status**:
  In VS Code or Cursor, check the `Flowscope` item in the bottom status bar or inspect the `Flowscope Language Server` Output Channel.
- **Verify binary location**:
  Run `which flowscope` in your terminal to ensure the executable is in your system `$PATH`, or set `flowscope.executablePath` in `settings.json`.
