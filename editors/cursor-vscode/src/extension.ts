import * as vscode from "vscode";
import {
  LanguageClient,
  LanguageClientOptions,
  ServerOptions,
  Executable,
} from "vscode-languageclient/node";

let client: LanguageClient | undefined;

export function activate(context: vscode.ExtensionContext) {
  const config = vscode.workspace.getConfiguration("flowscope");
  const executablePath = config.get<string>("executablePath", "flowscope");
  const modelsDir = config.get<string | null>("modelsDir", null);

  const args = ["lsp"];
  if (modelsDir) {
    args.push("--models-dir", modelsDir);
  }

  const serverExecutable: Executable = {
    command: executablePath,
    args: args,
    options: {
      env: {
        ...process.env,
        RUST_BACKTRACE: "1",
      },
    },
  };

  const serverOptions: ServerOptions = {
    run: serverExecutable,
    debug: serverExecutable,
  };

  const clientOptions: LanguageClientOptions = {
    documentSelector: [
      { scheme: "file", language: "python" },
      { scheme: "file", language: "javascript" },
      { scheme: "file", language: "typescript" },
      { scheme: "file", language: "javascriptreact" },
      { scheme: "file", language: "typescriptreact" },
      { scheme: "file", language: "go" },
    ],
    synchronize: {
      fileEvents: vscode.workspace.createFileSystemWatcher(
        "**/{*.py,*.js,*.ts,*.jsx,*.tsx,*.go,*.yaml,*.yml}"
      ),
    },
  };

  client = new LanguageClient(
    "flowscope-lsp",
    "Flowscope Security Linter",
    serverOptions,
    clientOptions
  );

  const statusBarItem = vscode.window.createStatusBarItem(
    vscode.StatusBarAlignment.Right,
    100
  );
  statusBarItem.text = "$(shield) Flowscope";
  statusBarItem.tooltip = "Flowscope Real-time SAST Security Daemon Active";
  statusBarItem.show();
  context.subscriptions.push(statusBarItem);

  const restartCommand = vscode.commands.registerCommand(
    "flowscope.restartServer",
    async () => {
      if (client) {
        vscode.window.showInformationMessage("Restarting Flowscope LSP daemon...");
        await client.stop();
        client.start();
        vscode.window.showInformationMessage("Flowscope LSP daemon restarted.");
      }
    }
  );
  context.subscriptions.push(restartCommand);

  const scanCommand = vscode.commands.registerCommand(
    "flowscope.scanWorkspace",
    () => {
      const terminal = vscode.window.createTerminal("Flowscope Scan");
      terminal.show();
      terminal.sendText(`${executablePath} scan .`);
    }
  );
  context.subscriptions.push(scanCommand);

  client.start();
}

export function deactivate(): Thenable<void> | undefined {
  if (!client) {
    return undefined;
  }
  return client.stop();
}
