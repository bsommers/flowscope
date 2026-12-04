# Flowscope Extension for Cursor & VS Code

Sub-second real-time Static Application Security Testing (SAST) taint analysis and vulnerability linting for Cursor, VS Code, Zed, and Neovim.

## Features

- ⚡ **Sub-15ms Live Keystroke Linting**: Continuous taint analysis running on active in-memory document buffers. Live lint and Scan Workspace follow the CLI default: framework request objects seed taint, and a bare parameter does not. A library audit uses `flowscope scan --source-mode all-params`. Editor scans do not call the opt-in LLM layer (`flowscope llm`).
- 🛡️ **Comprehensive CWE & MITRE Coverage**: Real-time detection across Python, JavaScript, TypeScript, and Go.
- 💡 **One-Click Quick-Fix Suppressions**: Inline `# flowscope: ignore[CWE-XXX]` code action proposals.
- 🔍 **Interactive Code Flow Tracing**: Inspect source-to-sink multi-hop propagation steps directly in editor tooltips.

---

## Editor Integration Guides

### 1. Cursor & Visual Studio Code

#### Installation
1. Install `flowscope` CLI on your machine:
   ```bash
   curl -sSL https://raw.githubusercontent.com/bsommers/flowscope/master/scripts/install.sh | bash
   ```
2. In Cursor or VS Code, package or link the extension:
   ```bash
   cd editors/cursor-vscode
   npm install
   npm run compile
   ```
3. Press `F5` to launch an Extension Development Host, or package as `.vsix`:
   ```bash
   npx @vscode/vsce package
   # Install in VS Code:
   code --install-extension flowscope-vscode-0.4.0.vsix
   # Or install in Cursor:
   cursor --install-extension flowscope-vscode-0.4.0.vsix
   ```

*See the comprehensive [LSP How-To Guide](../../docs/LSP_HOWTO.md) for detailed configuration, diagnostics schemas, and editor keymaps.*

#### Configuration (`settings.json`)
```json
{
  "flowscope.executablePath": "flowscope",
  "flowscope.modelsDir": null,
  "flowscope.enableTraceDecorations": true
}
```

---

### 2. Neovim (`nvim-lspconfig`)

Add the following to your `init.lua` or LSP configuration:

```lua
local lspconfig = require('lspconfig')
local configs = require('lspconfig.configs')

if not configs.flowscope then
  configs.flowscope = {
    default_config = {
      cmd = { 'flowscope', 'lsp' },
      filetypes = { 'python', 'javascript', 'typescript', 'go' },
      root_dir = lspconfig.util.root_pattern('.git', 'flowscope.yaml', 'pyproject.toml', 'package.json', 'go.mod'),
      settings = {},
    },
  }
end

lspconfig.flowscope.setup{}
```

---

### 3. Zed Editor

Add Flowscope to your Zed `settings.json`:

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
    "Python": { "language_servers": ["flowscope", "..."] },
    "TypeScript": { "language_servers": ["flowscope", "..."] },
    "Go": { "language_servers": ["flowscope", "..."] }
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
name = "go"
language-servers = [ "flowscope", "gopls" ]
```

---

## License

Apache-2.0
