import * as vscode from 'vscode';
import { VibeGuardProvider } from './VibeGuardProvider';
import { SecurityScanner, Finding } from './SecurityScanner';
import { rules } from './rules';

export function activate(context: vscode.ExtensionContext) {
    const provider = new VibeGuardProvider(context);
    
    // Register sidebar view provider
    context.subscriptions.push(
        vscode.window.registerWebviewViewProvider(VibeGuardProvider.viewType, provider)
    );

    // Create Diagnostic Collection for squiggly line markers
    const diagnosticCollection = vscode.languages.createDiagnosticCollection('vibeguard');
    context.subscriptions.push(diagnosticCollection);

    // Keep memory cache of findings synced with workspace state
    let workspaceFindings: Finding[] = context.workspaceState.get<Finding[]>('vibeguard.findings', []);

    // Initial populating of diagnostics from cache
    populateDiagnostics(workspaceFindings);

    // Helper to refresh state globally
    function updateFindings(findings: Finding[]) {
        workspaceFindings = findings;
        context.workspaceState.update('vibeguard.findings', findings);
        populateDiagnostics(findings);
        provider.updateFindings(findings);
    }

    // Maps findings data into VS Code diagnostics engine
    function populateDiagnostics(findings: Finding[]) {
        diagnosticCollection.clear();
        const fileMap = new Map<string, vscode.Diagnostic[]>();

        for (const finding of findings) {
            const range = new vscode.Range(
                new vscode.Position(finding.line, finding.character),
                new vscode.Position(finding.line, finding.character + finding.code.length)
            );

            let severity = vscode.DiagnosticSeverity.Information;
            if (finding.severity === 'Critical') {
                severity = vscode.DiagnosticSeverity.Error;
            } else if (finding.severity === 'Warning') {
                severity = vscode.DiagnosticSeverity.Warning;
            }

            const diagnostic = new vscode.Diagnostic(range, finding.message, severity);
            diagnostic.source = 'Vibe Guard';
            diagnostic.code = finding.ruleId;

            if (!fileMap.has(finding.file)) {
                fileMap.set(finding.file, []);
            }
            fileMap.get(finding.file)!.push(diagnostic);
        }

        for (const [file, diags] of fileMap.entries()) {
            diagnosticCollection.set(vscode.Uri.file(file), diags);
        }
    }

    // Scan a single document and update the cached findings
    async function scanActiveFile(document: vscode.TextDocument) {
        if (SecurityScanner.isExcluded(document.fileName)) {
            return;
        }

        try {
            const content = document.getText();
            const fileFindings = SecurityScanner.scanFile(document.fileName, content);

            // Replace outdated findings for this file
            const filteredFindings = workspaceFindings.filter(f => f.file !== document.fileName);
            const merged = [...filteredFindings, ...fileFindings];

            updateFindings(merged);
        } catch (err) {
            console.error('Vibe Guard: Real-time scan failed', err);
        }
    }

    // Debounced scan handler for keystrokes to ensure UI performance
    let scanTimeout: NodeJS.Timeout | undefined;
    function triggerDebouncedScan(document: vscode.TextDocument) {
        if (scanTimeout) {
            clearTimeout(scanTimeout);
        }
        scanTimeout = setTimeout(() => {
            scanActiveFile(document);
        }, 500);
    }

    // Register active document events
    context.subscriptions.push(
        vscode.workspace.onDidOpenTextDocument((doc) => scanActiveFile(doc)),
        vscode.workspace.onDidSaveTextDocument((doc) => scanActiveFile(doc)),
        vscode.workspace.onDidChangeTextDocument((event) => triggerDebouncedScan(event.document))
    );

    // Perform scan on currently active editor immediately
    if (vscode.window.activeTextEditor) {
        scanActiveFile(vscode.window.activeTextEditor.document);
    }

    // Register the scan command
    context.subscriptions.push(
        vscode.commands.registerCommand('vibeguard.scanWorkspace', async () => {
            const workspaceFolders = vscode.workspace.workspaceFolders;
            if (!workspaceFolders || workspaceFolders.length === 0) {
                vscode.window.showWarningMessage('Vibe Guard: No open workspace folder detected.');
                return;
            }

            provider.setScanning(true);

            await vscode.window.withProgress({
                location: vscode.ProgressLocation.Notification,
                title: "Vibe Guard: Auditing workspace security...",
                cancellable: false
            }, async () => {
                let allFindings: Finding[] = [];
                for (const folder of workspaceFolders) {
                    const findings = await SecurityScanner.scanWorkspace(folder.uri.fsPath);
                    allFindings = [...allFindings, ...findings];
                }
                updateFindings(allFindings);
            });

            provider.setScanning(false);
            vscode.window.showInformationMessage(`Vibe Guard: Audit complete! Found ${workspaceFindings.length} vulnerabilities.`);
        })
    );

    // Register Quick-Fix lightbulb provider
    context.subscriptions.push(
        vscode.languages.registerCodeActionsProvider(
            { scheme: 'file', language: '*' },
            new VibeGuardCodeActionProvider(),
            { providedCodeActionKinds: VibeGuardCodeActionProvider.providedCodeActionKinds }
        )
    );
}

// Lightbulb suggestion provider
class VibeGuardCodeActionProvider implements vscode.CodeActionProvider {
    public static readonly providedCodeActionKinds = [
        vscode.CodeActionKind.QuickFix
    ];

    public provideCodeActions(
        document: vscode.TextDocument,
        range: vscode.Range | vscode.Selection,
        context: vscode.CodeActionContext,
        token: vscode.CancellationToken
    ): vscode.CodeAction[] {
        const actions: vscode.CodeAction[] = [];

        for (const diagnostic of context.diagnostics) {
            if (diagnostic.source !== 'Vibe Guard') {
                continue;
            }

            const ruleId = diagnostic.code as string;
            const rule = rules.find(r => r.id === ruleId);
            if (!rule || !rule.fixCode) {
                continue;
            }

            const rawText = document.getText(diagnostic.range);
            const refactoredText = rule.fixCode(rawText);

            if (refactoredText === rawText) {
                continue;
            }

            const action = new vscode.CodeAction(`Refactor securely with Vibe Guard`, vscode.CodeActionKind.QuickFix);
            action.diagnostics = [diagnostic];
            action.edit = new vscode.WorkspaceEdit();
            action.edit.replace(document.uri, diagnostic.range, refactoredText);
            action.isPreferred = true;

            actions.push(action);
        }

        return actions;
    }
}

export function deactivate() {}
