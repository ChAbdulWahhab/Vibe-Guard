import * as fs from 'fs';
import * as path from 'path';
import { rules } from './rules';

export interface Finding {
    file: string;
    line: number; // 0-indexed for VS Code Range compatibility
    character: number;
    severity: 'Critical' | 'Warning' | 'Low';
    message: string;
    code: string;
    ruleId: string;
    fixCode?: string;
    refactoredSnippet?: string;
}

export class SecurityScanner {
    
    /**
     * Calculates the 0-indexed line number and character offset in the file content.
     */
    public static getLineAndCharacter(content: string, offset: number): { line: number; character: number } {
        const subStr = content.slice(0, offset);
        const lines = subStr.split('\n');
        const line = lines.length - 1;
        const character = lines[lines.length - 1].length;
        return { line, character };
    }

    /**
     * Scans a single file's content against all active security rules.
     */
    public static scanFile(filePath: string, content: string): Finding[] {
        const findings: Finding[] = [];
        if (!content) return findings;

        for (const rule of rules) {
            // Special rule check for missing rate limiter
            if (rule.id === 'missing-rate-limiting') {
                const match = rule.regex.exec(content);
                if (match) {
                    const hasRateLimit = /rateLimit|RateLimit|limiter/i.test(content);
                    if (!hasRateLimit) {
                        const { line, character } = this.getLineAndCharacter(content, match.index);
                        findings.push({
                            file: filePath,
                            line,
                            character,
                            severity: rule.severity,
                            message: rule.message,
                            code: match[0],
                            ruleId: rule.id,
                            fixCode: rule.fixCode(match[0]),
                            refactoredSnippet: rule.refactoredSnippet
                        });
                    }
                }
                continue;
            }

            // Standard RegExp scans
            let regex = rule.regex;
            if (!regex.global) {
                let flags = regex.flags;
                if (!flags.includes('g')) {
                    flags += 'g';
                }
                regex = new RegExp(regex.source, flags);
            }

            regex.lastIndex = 0;
            let match;
            while ((match = regex.exec(content)) !== null) {
                const { line, character } = this.getLineAndCharacter(content, match.index);
                findings.push({
                    file: filePath,
                    line,
                    character,
                    severity: rule.severity,
                    message: rule.message,
                    code: match[0],
                    ruleId: rule.id,
                    fixCode: rule.fixCode(match[0]),
                    refactoredSnippet: rule.refactoredSnippet
                });

                if (match[0].length === 0) {
                    regex.lastIndex++;
                }
            }
        }

        return findings;
    }

    /**
     * Determines whether a given file path is in the exclusion lists or has an unscanned extension.
     */
    public static isExcluded(filePath: string): boolean {
        const parts = filePath.split(/[\\/]/);
        const excludedDirs = ['node_modules', 'dist', '.git', 'out', '.next', '.nuxt', 'build'];
        const excludedFiles = ['package-lock.json', 'yarn.lock'];
        
        if (parts.some(part => excludedDirs.includes(part))) {
            return true;
        }
        
        const filename = parts[parts.length - 1];
        if (excludedFiles.includes(filename)) {
            return true;
        }
        
        const ext = path.extname(filename).toLowerCase();
        return !['.js', '.jsx', '.ts', '.tsx'].includes(ext);
    }

    /**
     * Recursively walks the directory and runs scanFile on all matching files under 1MB.
     */
    public static async scanWorkspace(workspacePath: string): Promise<Finding[]> {
        let findings: Finding[] = [];
        const excludedDirs = ['node_modules', 'dist', '.git', 'out', '.next', '.nuxt', 'build'];

        const walk = async (dir: string): Promise<string[]> => {
            let files: string[] = [];
            try {
                const list = await fs.promises.readdir(dir, { withFileTypes: true });
                for (const entry of list) {
                    const res = path.join(dir, entry.name);
                    if (entry.isDirectory()) {
                        if (excludedDirs.includes(entry.name)) {
                            continue;
                        }
                        files = files.concat(await walk(res));
                    } else if (entry.isFile()) {
                        files.push(res);
                    }
                }
            } catch (err) {
                console.error(`Vibe Guard: Error reading directory ${dir}:`, err);
            }
            return files;
        };

        const allFiles = await walk(workspacePath);
        
        for (const filePath of allFiles) {
            if (this.isExcluded(filePath)) {
                continue;
            }

            try {
                const stat = await fs.promises.stat(filePath);
                // 1MB performance guardrail
                if (stat.size > 1024 * 1024) {
                    continue;
                }

                const content = await fs.promises.readFile(filePath, 'utf8');
                const fileFindings = this.scanFile(filePath, content);
                findings = findings.concat(fileFindings);
            } catch (err) {
                console.error(`Vibe Guard: Error scanning file ${filePath}:`, err);
            }
        }

        return findings;
    }
}
