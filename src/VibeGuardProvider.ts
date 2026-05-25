import * as vscode from 'vscode';
import * as path from 'path';
import { Finding, SecurityScanner } from './SecurityScanner';

export class VibeGuardProvider implements vscode.WebviewViewProvider {
    public static readonly viewType = 'vibeguard.sidebar';
    private _view?: vscode.WebviewView;
    private _findings: Finding[] = [];

    constructor(
        private readonly _context: vscode.ExtensionContext,
    ) {
        this._findings = this._context.workspaceState.get<Finding[]>('vibeguard.findings', []);
    }

    public resolveWebviewView(
        webviewView: vscode.WebviewView,
        context: vscode.WebviewViewResolveContext,
        _token: vscode.CancellationToken,
    ) {
        this._view = webviewView;

        webviewView.webview.options = {
            enableScripts: true,
            localResourceRoots: [
                this._context.extensionUri
            ]
        };

        webviewView.webview.html = this._getHtmlForWebview(webviewView.webview);

        webviewView.webview.onDidReceiveMessage(async (data) => {
            switch (data.command) {
                case 'ready':
                    this.postFindingsToWebview();
                    break;
                case 'scanWorkspace':
                    vscode.commands.executeCommand('vibeguard.scanWorkspace');
                    break;
                case 'openFile':
                    this._openFileInEditor(data.file, data.line, data.character);
                    break;
                case 'applyFix':
                    await this._applyFixInEditor(data);
                    break;
            }
        });
    }

    public updateFindings(findings: Finding[]) {
        this._findings = findings;
        this._context.workspaceState.update('vibeguard.findings', findings);
        this.postFindingsToWebview();
    }

    public setScanning(isScanning: boolean) {
        this._view?.webview.postMessage({
            type: 'setScanning',
            isScanning
        });
    }

    private postFindingsToWebview() {
        this._view?.webview.postMessage({
            type: 'updateFindings',
            findings: this._findings
        });
    }

    private async _openFileInEditor(filePath: string, line: number, character: number) {
        try {
            const uri = vscode.Uri.file(filePath);
            const document = await vscode.workspace.openTextDocument(uri);
            const editor = await vscode.window.showTextDocument(document);
            
            const position = new vscode.Position(line, character);
            editor.selection = new vscode.Selection(position, position);
            editor.revealRange(new vscode.Range(position, position), vscode.TextEditorRevealType.InCenter);
        } catch (err) {
            vscode.window.showErrorMessage(`Vibe Guard: Could not open file: ${path.basename(filePath)}`);
        }
    }

    private async _applyFixInEditor(data: { file: string; line: number; character: number; code: string; fixCode: string }) {
        try {
            const uri = vscode.Uri.file(data.file);
            const document = await vscode.workspace.openTextDocument(uri);
            const editor = await vscode.window.showTextDocument(document);

            const lineText = document.lineAt(data.line).text;
            let range: vscode.Range | undefined;

            if (lineText.includes(data.code)) {
                const startChar = lineText.indexOf(data.code);
                range = new vscode.Range(
                    new vscode.Position(data.line, startChar),
                    new vscode.Position(data.line, startChar + data.code.length)
                );
            } else {
                const fullText = document.getText();
                const globalIndex = fullText.indexOf(data.code);
                if (globalIndex !== -1) {
                    const startPos = document.positionAt(globalIndex);
                    const endPos = document.positionAt(globalIndex + data.code.length);
                    range = new vscode.Range(startPos, endPos);
                }
            }

            if (range) {
                const success = await editor.edit((editBuilder) => {
                    editBuilder.replace(range!, data.fixCode);
                });
                if (success) {
                    vscode.window.showInformationMessage('Vibe Guard: Quick-Fix applied!');
                    vscode.commands.executeCommand('vibeguard.scanWorkspace');
                } else {
                    vscode.window.showErrorMessage('Vibe Guard: Failed to apply edits.');
                }
            } else {
                vscode.window.showErrorMessage('Vibe Guard: Could not locate the insecure code to refactor.');
            }
        } catch (err) {
            vscode.window.showErrorMessage('Vibe Guard: Error applying quick-fix.');
        }
    }

    private _getHtmlForWebview(webview: vscode.Webview): string {
        const styleUri = webview.asWebviewUri(vscode.Uri.joinPath(this._context.extensionUri, 'media', 'main.css'));

        return `<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src ${webview.cspSource} 'unsafe-inline'; script-src 'unsafe-inline';">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <link href="${styleUri}" rel="stylesheet">
    <title>Vibe Guard Auditor</title>
</head>
<body>
    <div class="header-container">
        <div class="title-row">
            <h1>Vibe Guard Auditor</h1>
        </div>
        <button class="btn-primary" id="scanBtn">
            <svg width="12" height="12" viewBox="0 0 16 16" fill="currentColor">
                <path d="M11.742 10.344a6.5 6.5 0 1 0-1.397 1.398h-.001c.03.04.062.078.098.115l3.85 3.85a1 1 0 0 0 1.415-1.414l-3.85-3.85a1.007 1.007 0 0 0-.115-.1zM12 6.5a5.5 5.5 0 1 1-11 0 5.5 5.5 0 0 1 11 0z"/>
            </svg>
            Scan Workspace
        </button>
        <div class="progress-container" id="progressContainer">
            <div class="progress-bar"></div>
        </div>
        <div class="vibe-panel" id="vibePanel">
            <div class="vibe-score-container">
                <div class="vibe-score grade-aplus" id="vibeScore">A+</div>
            </div>
            <div class="vibe-info">
                <div class="vibe-title">Vibe-Check Status</div>
                <div class="vibe-desc" id="vibeDesc">Secure</div>
                <div class="stats-row">
                    <span class="stats-item">📁 <span id="statsFiles">0</span> files</span>
                    <span class="stats-item">⚠️ <span id="statsIssues">0</span> issues</span>
                </div>
            </div>
        </div>
    </div>

    <div class="findings-container" id="findings">
        <div class="empty-state">
            <svg width="32" height="32" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" opacity="0.5">
                <path d="M22 11.08V12a10 10 0 1 1-5.93-9.14" stroke-linecap="round" stroke-linejoin="round"/>
                <polyline points="22 4 12 14.01 9 11.01" stroke-linecap="round" stroke-linejoin="round"/>
            </svg>
            <div>No scan results found. Trigger "Scan Workspace" to begin.</div>
        </div>
    </div>

    <script>
        const vscode = acquireVsCodeApi();

        const previousState = vscode.getState();
        if (previousState && previousState.findings) {
            renderFindings(previousState.findings);
        }

        vscode.postMessage({ command: 'ready' });

        document.getElementById('scanBtn').onclick = () => {
            vscode.postMessage({ command: 'scanWorkspace' });
        };

        window.addEventListener('message', (event) => {
            const message = event.data;
            switch (message.type) {
                case 'setScanning':
                    toggleProgress(message.isScanning);
                    break;
                case 'updateFindings':
                    vscode.setState({ findings: message.findings });
                    renderFindings(message.findings);
                    break;
            }
        });

        function toggleProgress(show) {
            const progress = document.getElementById('progressContainer');
            const scanBtn = document.getElementById('scanBtn');
            if (show) {
                progress.style.display = 'block';
                scanBtn.disabled = true;
                scanBtn.innerText = 'Scanning...';
            } else {
                progress.style.display = 'none';
                scanBtn.disabled = false;
                scanBtn.innerHTML = \`<svg width="12" height="12" viewBox="0 0 16 16" fill="currentColor" style="margin-right: 6px;"><path d="M11.742 10.344a6.5 6.5 0 1 0-1.397 1.398h-.001c.03.04.062.078.098.115l3.85 3.85a1 1 0 0 0 1.415-1.414l-3.85-3.85a1.007 1.007 0 0 0-.115-.1zM12 6.5a5.5 5.5 0 1 1-11 0 5.5 5.5 0 0 1 11 0z"/></svg> Scan Workspace\`;
            }
        }

        function escapeHtml(unsafe) {
            if (!unsafe) return '';
            return unsafe
                .replace(/&/g, "&amp;")
                .replace(/</g, "&lt;")
                .replace(/>/g, "&gt;")
                .replace(/"/g, "&quot;")
                .replace(/'/g, "&#039;");
        }

        function getRelativeOrBasename(filePath) {
            const parts = filePath.split(/[\\\\/]/);
            if (parts.length > 2) {
                return parts.slice(-2).join('/');
            }
            return filePath;
        }

        function updateVibeCheckScore(grade, desc, gradeClass, filesCount, issuesCount) {
            const scoreEl = document.getElementById('vibeScore');
            const descEl = document.getElementById('vibeDesc');
            
            scoreEl.className = 'vibe-score ' + gradeClass;
            scoreEl.innerText = grade;
            descEl.innerText = desc;
            
            document.getElementById('statsFiles').innerText = filesCount;
            document.getElementById('statsIssues').innerText = issuesCount;
        }

        function renderFindings(findings) {
            const container = document.getElementById('findings');
            container.innerHTML = '';

            if (!findings || findings.length === 0) {
                container.innerHTML = \`<div class="empty-state">
                    <svg width="32" height="32" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" opacity="0.5">
                        <path d="M22 11.08V12a10 10 0 1 1-5.93-9.14" stroke-linecap="round" stroke-linejoin="round"/>
                        <polyline points="22 4 12 14.01 9 11.01" stroke-linecap="round" stroke-linejoin="round"/>
                    </svg>
                    <div>No vulnerabilities detected. Your codebase is secure.</div>
                </div>\`;
                updateVibeCheckScore('A+', 'Secure', 'grade-aplus', 0, 0);
                return;
            }

            const fileGroups = {};
            let critical = 0, warning = 0, low = 0;

            findings.forEach(finding => {
                if (!fileGroups[finding.file]) {
                    fileGroups[finding.file] = [];
                }
                fileGroups[finding.file].push(finding);

                if (finding.severity === 'Critical') critical++;
                else if (finding.severity === 'Warning') warning++;
                else if (finding.severity === 'Low') low++;
            });

            let grade = 'A+';
            let desc = 'Secure';
            let gradeClass = 'grade-aplus';

            if (critical > 0) {
                grade = 'F';
                desc = 'Critical Failures';
                gradeClass = 'grade-fail';
            } else if (warning > 2) {
                grade = 'D';
                desc = 'High Risk';
                gradeClass = 'grade-warning';
            } else if (warning > 0) {
                grade = 'C';
                desc = 'Risk Warnings';
                gradeClass = 'grade-warning';
            } else if (low > 3) {
                grade = 'B';
                desc = 'Minor Issues';
                gradeClass = 'grade-aplus';
            } else if (low > 0) {
                grade = 'B+';
                desc = 'Minor Warnings';
                gradeClass = 'grade-aplus';
            }

            updateVibeCheckScore(grade, desc, gradeClass, Object.keys(fileGroups).length, findings.length);

            Object.keys(fileGroups).forEach(filePath => {
                const groupFindings = fileGroups[filePath];
                const displayPath = getRelativeOrBasename(filePath);

                const details = document.createElement('details');
                details.className = 'file-node';
                details.open = true;

                const summary = document.createElement('summary');
                summary.className = 'file-summary';
                summary.innerHTML = \`<div class="file-title-left">
                    <svg width="14" height="14" viewBox="0 0 16 16" fill="currentColor" opacity="0.7">
                        <path d="M4 1.5A1.5 1.5 0 0 1 5.5 0h5.086a1.5 1.5 0 0 1 1.06.44l3.914 3.914A1.5 1.5 0 0 1 16 5.414V14.5a1.5 1.5 0 0 1-1.5 1.5h-9A1.5 1.5 0 0 1 4 14.5v-13z"/>
                    </svg>
                    <span class="file-name" title="\${escapeHtml(filePath)}">\${escapeHtml(displayPath)}</span>
                </div>
                <span class="file-badge-count">\${groupFindings.length}</span>\`;
                details.appendChild(summary);

                const list = document.createElement('div');
                list.className = 'file-findings-list';

                groupFindings.forEach(finding => {
                    const card = document.createElement('div');
                    card.className = 'finding-card severity-' + finding.severity.toLowerCase();

                    const cardHeader = document.createElement('div');
                    cardHeader.className = 'finding-card-header';
                    cardHeader.onclick = () => {
                        vscode.postMessage({
                            command: 'openFile',
                            file: finding.file,
                            line: finding.line,
                            character: finding.character
                        });
                    };
                    cardHeader.innerHTML = \`<div class="finding-title">\${escapeHtml(finding.message.split('.')[0])}</div>
                    <span class="badge \${finding.severity.toLowerCase()}">\${finding.severity}</span>\`;
                    card.appendChild(cardHeader);

                    const msg = document.createElement('div');
                    msg.className = 'finding-msg';
                    msg.innerText = finding.message;
                    card.appendChild(msg);

                    const codeContainer = document.createElement('div');
                    codeContainer.className = 'code-container';

                    const riskTitle = document.createElement('div');
                    riskTitle.className = 'code-title';
                    riskTitle.innerText = 'Risk Line';
                    codeContainer.appendChild(riskTitle);

                    const riskPre = document.createElement('pre');
                    riskPre.className = 'code-block insecure';
                    riskPre.innerText = finding.code;
                    codeContainer.appendChild(riskPre);

                    if (finding.refactoredSnippet) {
                        const secureTitle = document.createElement('div');
                        secureTitle.className = 'code-title';
                        secureTitle.innerText = 'Secure Alternative';
                        codeContainer.appendChild(secureTitle);

                        const securePre = document.createElement('pre');
                        securePre.className = 'code-block secure';
                        securePre.innerText = finding.refactoredSnippet;
                        codeContainer.appendChild(securePre);
                    }

                    card.appendChild(codeContainer);

                    const actions = document.createElement('div');
                    actions.className = 'finding-actions';
                    
                    const loc = document.createElement('a');
                    loc.className = 'location-link';
                    loc.innerText = 'Line ' + (finding.line + 1) + ', Char ' + (finding.character + 1);
                    loc.onclick = () => {
                        vscode.postMessage({
                            command: 'openFile',
                            file: finding.file,
                            line: finding.line,
                            character: finding.character
                        });
                    };
                    actions.appendChild(loc);

                    if (finding.fixCode) {
                        const fixBtn = document.createElement('button');
                        fixBtn.className = 'btn-secondary';
                        fixBtn.innerHTML = \`<svg width="10" height="10" viewBox="0 0 16 16" fill="currentColor" style="margin-right: 4px;"><path d="M9.3 1.8L14.2 6.7L6.1 14.8H1.2V9.9L9.3 1.8ZM9.3 0.4L0 9.7V16H6.3L15.6 6.7L9.3 0.4Z"/></svg>Quick Fix\`;
                        fixBtn.onclick = () => {
                            vscode.postMessage({
                                command: 'applyFix',
                                file: finding.file,
                                line: finding.line,
                                character: finding.character,
                                code: finding.code,
                                fixCode: finding.fixCode
                            });
                        };
                        actions.appendChild(fixBtn);
                    }

                    card.appendChild(actions);
                    list.appendChild(card);
                });

                details.appendChild(list);
                container.appendChild(details);
            });
        }
    </script>
</body>
</html>
`;
    }
}
