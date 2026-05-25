export interface SecurityRule {
    id: string;
    name: string;
    severity: 'Critical' | 'Warning' | 'Low';
    category: 'Backend' | 'Frontend';
    regex: RegExp;
    message: string;
    refactoredSnippet: string;
    fixCode: (match: string) => string;
}

export const rules: SecurityRule[] = [
    {
        id: 'sql-injection-interpolation',
        name: 'SQL Injection - Template Literal Interpolation',
        severity: 'Critical',
        category: 'Backend',
        regex: /\.(query|execute)\(\s*`([\s\S]*?\$\{[\s\S]*?)\`\s*\)/,
        message: 'SQL query contains direct template literal interpolation. This can lead to SQL Injection. Use parameterized queries instead.',
        refactoredSnippet: 'db.query("SELECT * FROM users WHERE username = ? AND status = ?", [username, status])',
        fixCode: (match: string) => {
            const queryMatch = match.match(/\.(query|execute)\(\s*`([\s\S]*?)`\s*\)/);
            if (!queryMatch) return match;
            const method = queryMatch[1];
            const sqlContent = queryMatch[2];
            
            const vars: string[] = [];
            const parameterizedSql = sqlContent.replace(/\$\{([\s\S]*?)\}/g, (_, p1) => {
                vars.push(p1.trim());
                return "?";
            });
            
            return `.${method}("${parameterizedSql.replace(/"/g, '\\"')}", [${vars.join(', ')}])`;
        }
    },
    {
        id: 'sql-injection-concatenation',
        name: 'SQL Injection - String Concatenation',
        severity: 'Critical',
        category: 'Backend',
        regex: /\.(query|execute)\(\s*(["'])([\s\S]*?)\2\s*\+\s*([a-zA-Z0-9_$.()\[\]]+)\s*\)/,
        message: 'SQL query contains direct string concatenation. This can lead to SQL Injection. Use parameterized queries instead.',
        refactoredSnippet: 'db.query("SELECT * FROM users WHERE id = ?", [id])',
        fixCode: (match: string) => {
            const queryMatch = match.match(/\.(query|execute)\(\s*(["'])([\s\S]*?)\2\s*\+\s*([\s\S]+?)\s*\)/);
            if (!queryMatch) return match;
            const method = queryMatch[1];
            const quote = queryMatch[2];
            const sqlContent = queryMatch[3];
            const expr = queryMatch[4].trim();
            return `.${method}(${quote}${sqlContent}?${quote}, [${expr}])`;
        }
    },
    {
        id: 'weak-hashing-md5',
        name: 'Weak Hashing - MD5 Algorithm',
        severity: 'Warning',
        category: 'Backend',
        regex: /\bcreateHash\(\s*['"]md5['"]\s*\)/i,
        message: 'MD5 is a cryptographically broken hashing algorithm prone to collision attacks. Use SHA-256 or bcrypt instead.',
        refactoredSnippet: 'crypto.createHash("sha256")',
        fixCode: (match: string) => match.replace(/['"]md5['"]/i, '"sha256"')
    },
    {
        id: 'weak-hashing-sha1',
        name: 'Weak Hashing - SHA-1 Algorithm',
        severity: 'Warning',
        category: 'Backend',
        regex: /\bcreateHash\(\s*['"]sha1['"]\s*\)/i,
        message: 'SHA-1 is a weak cryptographic hashing algorithm. Use SHA-256 or bcrypt instead.',
        refactoredSnippet: 'crypto.createHash("sha256")',
        fixCode: (match: string) => match.replace(/['"]sha1['"]/i, '"sha256"')
    },
    {
        id: 'insecure-cors',
        name: 'Insecure CORS Configuration',
        severity: 'Critical',
        category: 'Backend',
        regex: /\borigin\s*:\s*['"]\*['"]|\bAccess-Control-Allow-Origin['"]?\s*,\s*['"]\*['"]|\.setHeader\(\s*['"]Access-Control-Allow-Origin['"]\s*,\s*['"]\*['"]\s*\)/,
        message: 'Allowing all origins (*) exposes endpoint data to CSRF and cross-origin reads. Specify explicit trusted origins.',
        refactoredSnippet: 'origin: process.env.ALLOWED_ORIGINS ? process.env.ALLOWED_ORIGINS.split(",") : "https://mytrusteddomain.com"',
        fixCode: (match: string) => {
            if (match.includes('origin')) {
                return match.replace(/['"]\*['"]/, 'process.env.ALLOWED_ORIGIN || "https://mytrusteddomain.com"');
            }
            return match.replace(/['"]\*['"]/, 'process.env.ALLOWED_ORIGIN || "https://mytrusteddomain.com"');
        }
    },
    {
        id: 'missing-rate-limiting',
        name: 'Missing Rate Limiting (Express)',
        severity: 'Warning',
        category: 'Backend',
        regex: /\bconst\s+(\w+)\s*=\s*express\(\)/,
        message: 'Express application initialization detected. Global rate limiting should be configured to prevent Denial of Service (DoS).',
        refactoredSnippet: 'const rateLimit = require("express-rate-limit");\nconst limiter = rateLimit({ windowMs: 15 * 60 * 1000, max: 100 });\napp.use(limiter);',
        fixCode: (match: string) => {
            const appMatch = match.match(/\bconst\s+(\w+)\s*=\s*express\(\)/);
            const appName = appMatch ? appMatch[1] : 'app';
            return `${match}\nconst rateLimit = require("express-rate-limit");\nconst limiter = rateLimit({ windowMs: 15 * 60 * 1000, max: 100 });\n${appName}.use(limiter);`;
        }
    },
    {
        id: 'exposed-secrets-stripe',
        name: 'Exposed Stripe Secret Key',
        severity: 'Critical',
        category: 'Frontend',
        regex: /\bsk_(?:live|test)_[0-9a-zA-Z]{24,}\b/,
        message: 'Hardcoded Stripe credentials detected in source file. Move keys to secure environment variables.',
        refactoredSnippet: 'process.env.STRIPE_SECRET_KEY',
        fixCode: () => 'process.env.STRIPE_SECRET_KEY'
    },
    {
        id: 'exposed-secrets-firebase',
        name: 'Exposed Firebase API Key',
        severity: 'Warning',
        category: 'Frontend',
        regex: /\bAIzaSy[0-9A-Za-z-_]{33}\b/,
        message: 'Firebase API key detected. Ensure key restriction policies are active in Google Cloud Console, and prefer loading from environment configuration.',
        refactoredSnippet: 'process.env.FIREBASE_API_KEY',
        fixCode: () => 'process.env.FIREBASE_API_KEY'
    },
    {
        id: 'exposed-secrets-aws',
        name: 'Exposed AWS Access Key ID',
        severity: 'Critical',
        category: 'Frontend',
        regex: /\b(?:AKIA|ASCA|ASIA)[A-Z0-9]{16}\b/,
        message: 'AWS Access Key ID exposed in code. Use IAM roles, config files, or load via environment variables.',
        refactoredSnippet: 'process.env.AWS_ACCESS_KEY_ID',
        fixCode: () => 'process.env.AWS_ACCESS_KEY_ID'
    },
    {
        id: 'xss-dangerously-set-inner-html',
        name: 'Unsafe DOM Injection - dangerouslySetInnerHTML',
        severity: 'Critical',
        category: 'Frontend',
        regex: /dangerouslySetInnerHTML\s*=\s*\{\s*\{\s*__html\s*:\s*([\s\S]*?)\}\s*\}/,
        message: 'Direct HTML injection bypasses React safety and allows Cross-Site Scripting (XSS). Wrap input in DOMPurify.sanitize().',
        refactoredSnippet: 'dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(untrustedContent) }}',
        fixCode: (match: string) => {
            const innerMatch = match.match(/__html\s*:\s*([\s\S]+?)\s*\}\s*\}/);
            if (!innerMatch) return match;
            const expr = innerMatch[1].trim();
            return `dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(${expr}) }}`;
        }
    },
    {
        id: 'xss-inner-html',
        name: 'Unsafe DOM Injection - innerHTML Assignment',
        severity: 'Critical',
        category: 'Frontend',
        regex: /\.innerHTML\s*=\s*(["'\`a-zA-Z0-9_$.()\[\]\s+{}]+)/,
        message: 'Writing directly to innerHTML can lead to arbitrary JavaScript execution in the browser context. Use textContent or DOMPurify.',
        refactoredSnippet: 'element.textContent = safeText;',
        fixCode: (match: string) => match.replace(/\.innerHTML\s*=/, '.textContent =')
    },
    {
        id: 'insecure-storage-local',
        name: 'Insecure Storage - LocalStorage SetItem',
        severity: 'Warning',
        category: 'Frontend',
        regex: /localStorage\.(?:setItem\(\s*['"](?:jwt|token|session|user|password|auth|creds|credentials)['"]\s*,\s*|(?!(?:getItem|removeItem|clear)\b)(?:jwt|token|session|user|password|auth|creds|credentials)\s*=)/,
        message: 'Storing authentication tokens or user credentials in localStorage exposes them to script access during XSS. Use Secure HttpOnly Cookies.',
        refactoredSnippet: 'document.cookie = "session=token; Secure; HttpOnly; SameSite=Strict"',
        fixCode: (match: string) => match
    },
    {
        id: 'insecure-storage-session',
        name: 'Insecure Storage - SessionStorage SetItem',
        severity: 'Warning',
        category: 'Frontend',
        regex: /sessionStorage\.(?:setItem\(\s*['"](?:jwt|token|session|user|password|auth|creds|credentials)['"]\s*,\s*|(?!(?:getItem|removeItem|clear)\b)(?:jwt|token|session|user|password|auth|creds|credentials)\s*=)/,
        message: 'Storing credentials in sessionStorage makes them accessible via XSS scripts. Prefer memory state or Secure HttpOnly Cookies.',
        refactoredSnippet: 'document.cookie = "session=token; Secure; HttpOnly; SameSite=Strict"',
        fixCode: (match: string) => match
    }
];
