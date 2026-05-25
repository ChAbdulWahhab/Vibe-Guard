# Vibe Guard

[![Build Status](https://img.shields.io/badge/build-passing-brightgreen?style=flat-square)](https://github.com/vibeguard/vibeguard)
[![VS Code Extension](https://img.shields.io/badge/platform-vscode-blue?style=flat-square)](https://marketplace.visualstudio.com)
[![License](https://img.shields.io/badge/license-MIT-blue?style=flat-square)](LICENSE)
[![Security](https://img.shields.io/badge/security-local--first-success?style=flat-square)](https://github.com/vibeguard/vibeguard)

Vibe Guard is a lightweight, zero-dependency, local-first static analysis engine designed to audit security vulnerabilities in JavaScript and TypeScript files. Operating directly within the editor via a VS Code Webview Sidebar, Vibe Guard executes RegExp and token-based checks locally to ensure complete code privacy and low latency.

---

## Key Features

- **Local Static Analysis**: Scans source code offline using optimized regex and token patterns without submitting payload data to external servers.
- **Diagnostics and Squiggles**: Generates real-time editor diagnostics linked to standard warning and error levels in the VS Code problems pane.
- **Interactive Webview Sidebar**: Displays a calculated codebase security grade, structural collapsible file lists, and refactored code blocks side-by-side.
- **Automated Refactoring (Quick-Fixes)**: Registers a native `CodeActionProvider` offering safe refactored alternatives for insecure patterns directly inside the editor or Webview UI.
- **Performance Guardrails**: Automatically skips files exceeding 1MB in size and omits built assets, dependencies, and lockfiles (e.g. `node_modules`, `dist`, `.next`, `.nuxt`, `build`, `package-lock.json`, `yarn.lock`).

---

## Vulnerability Detection Coverage

Vibe Guard scans for several categories of security vulnerabilities across frontend and backend codebases:

### Backend Vulnerabilities
1. **SQL Injection**: Raw string interpolation or concatenation inside `.query()` or `.execute()` blocks.
2. **Weak Hashing**: Usage of outdated hash functions such as `md5` or `sha1`.
3. **Insecure CORS**: Permissive `Access-Control-Allow-Origin: "*"` declarations.
4. **Missing Rate Limiting**: Detection of Express initializations that lack global rate limit middlewares.

### Frontend Vulnerabilities
1. **Exposed Secrets**: Hardcoded API keys and tokens matching high-entropy regex (e.g., Stripe secret keys, Firebase API keys, AWS credentials).
2. **XSS Vectors**: Direct DOM injections via vanilla `innerHTML` or React's `dangerouslySetInnerHTML`.
3. **Insecure Storage**: Direct assignment of JWTs, authentication tokens, or credentials into `localStorage` or `sessionStorage`.

---

## Architectural File Structure

```
vibeguard/
├── .vscode/
│   └── launch.json              # Extension launch configuration
├── src/
│   ├── extension.ts             # Entry point (Activation, Diagnostics, CodeActions registration)
│   ├── SecurityScanner.ts       # Traversal and static analysis engine
│   ├── VibeGuardProvider.ts     # Sidebar Webview GUI controller
│   └── rules.ts                 # Vulnerability patterns and refactoring logic
├── media/
│   ├── main.css                 # Webview stylesheet using native VS Code theme variables
│   └── icon.svg                 # Sidebar View Container icon
├── .gitignore
├── package.json                 # Extension configuration and vscode contributions
├── tsconfig.json                # TypeScript compilation config
└── README.md
```

---

## Installation & Setup

To install and compile the extension locally:

1. Clone the repository and navigate to the directory:
   ```bash
   cd vibeguard
   ```

2. Install the developer dependencies:
   ```bash
   npm install
   ```

3. Compile the TypeScript source code:
   ```bash
   npm run compile
   ```

---

## Debugging and Development

1. Open the project root directory in VS Code.
2. Press `F5` (or click `Run Extension` in the Run & Debug view). This launches a new VS Code window (Extension Development Host) with Vibe Guard enabled.
3. Open a target workspace in the Extension Development Host window.
4. Click the Vibe Guard logo in the sidebar activity bar to access the Webview UI.
5. Trigger **Scan Workspace** to audit files. Hovering over identified lines in the editor will reveal diagnostics and the Quick-Fix option.
