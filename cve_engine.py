import ast
import json
import os
import re
from datetime import datetime, timezone
import requests
import os
import time
import urllib3
import socket
import ssl
import hashlib
import math
from collections import defaultdict
from urllib.parse import urlparse
from scoped_http import (
    ScopeValidationError,
    create_pinned_socket,
    resolve_pinned_address,
    scoped_request,
)

urllib3.disable_warnings(
    urllib3.exceptions.InsecureRequestWarning
)

def safe_regex_text(value):
    if isinstance(value, str):
        return value
    if isinstance(value, bytes):
        try:
            return value.decode('utf-8', errors='ignore')
        except Exception:
            return value.decode('latin-1', errors='ignore')
    if value is None:
        return ''
    try:
        return str(value)
    except Exception:
        return ''


def safe_search(pattern, string, flags=0):
    try:
        return re.search(pattern, safe_regex_text(string), flags)
    except Exception:
        return None


def safe_findall(pattern, string, flags=0):
    try:
        return re.findall(pattern, safe_regex_text(string), flags)
    except Exception:
        return []


def safe_match(pattern, string, flags=0):
    try:
        return re.match(pattern, safe_regex_text(string), flags)
    except Exception:
        return None


def safe_finditer(pattern, string, flags=0):
    try:
        return list(re.finditer(pattern, safe_regex_text(string), flags))
    except Exception:
        return []


def safe_sub(pattern, repl, string, flags=0):
    try:
        return re.sub(pattern, repl, safe_regex_text(string), flags=flags)
    except Exception:
        return safe_regex_text(string)


# =====================================================================
# HYBRID STATIC CWE RULE ENGINE
# =====================================================================

LANGUAGE_EXTENSIONS = {
    ".py": "python",
    ".php": "php",
    ".java": "java",
    ".js": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "typescript",
    ".sql": "sql",
    ".c": "c",
    ".cpp": "c++",
    ".cc": "c++",
    ".cxx": "c++",
    ".cs": "c#",
    ".go": "go",
    ".rs": "rust"
}

LANGUAGE_HINTS = {
    "python": [
        r"\bdef\b",
        r"\bimport\b",
        r"\bself\b",
        r"\basync\b",
        r"\bawait\b",
        r"\binput\s*\(",
        r"\beval\s*\(",
        r"\bexec\s*\(",
        r"\bcompile\s*\(",
        r"\bos\.system\b",
        r"\bhashlib\.\w+\b",
        r"\brandom\.randint\b",
        r"\bprint\s*\(",
        r"\bcursor\.execute\b",
        r"\bsqlite3?\.connect\b",
        r"\b(import\s+sqlite3|from\s+sqlite3\s+import)\b",
        r"\bf['\"]"
    ],
    "php": [
        r"<\?php",
        r"\$[a-zA-Z_]\w*",
        r"->",
        r"\becho\b",
        r"\bfunction\s+[a-zA-Z_]\w*\s*\("
    ],
    "java": [
        r"\bpublic class\b",
        r"System\.out\.println",
        r"import\s+java\.",
        r"new\s+[A-Z]",
        r"\bpackage\b",
        r"\bpublic static void main\s*\("
    ],
    "javascript": [
        r"console\.log",
        r"document\.",
        r"window\.",
        r"function\s*\(",
        r"\bvar\b",
        r"\blet\b",
        r"\bconst\b",
        r"=>",
        r"new\s+Function\s*\("
    ],
    "typescript": [
        r"interface\b",
        r":\s*(string|number|boolean|any|unknown)\b",
        r"export\s+(default|class|interface)\b"
    ],
    "c": [
        r"#include",
        r"\bprintf\(",
        r"\bscanf\("
    ],
    "c++": [
        r"#include",
        r"std::",
        r"\bcout\s*<<",
        r"\btemplate<"
    ],
    "c#": [
        r"using System;",
        r"namespace\b",
        r"\bConsole\.WriteLine\b"
    ],
    "go": [
        r"package\s+main",
        r"fmt\.Print",
        r"func\s+main\s*\(",
        r"func\s+[a-zA-Z_]\w*\s*\("
    ],
    "rust": [
        r"fn\s+main\s*\(",
        r"let mut\b",
        r"std::",
        r"extern crate\b",
        r"use\s+std::"
    ],
    "sql": [
        r"\bSELECT\b",
        r"\bINSERT\b",
        r"\bUPDATE\b",
        r"\bDELETE\b",
        r"\bFROM\b",
        r"\bWHERE\b",
        r"\bJOIN\b",
        r"\bCREATE TABLE\b",
        r"\bDROP TABLE\b"
    ]
}

LANGUAGE_NAMES = {
    "c++": "C++",
    "c#": "C#",
    "sql": "SQL",
    "javascript": "JavaScript",
    "typescript": "TypeScript",
    "php": "PHP",
    "go": "Go",
    "rust": "Rust",
    "java": "Java",
    "python": "Python",
    "c": "C"
}

TAINT_SOURCE_PATTERNS = {
    "generic": [
        r"\binput\s*\(",
        r"\brequest\.(GET|POST|args|form|params|body|values|json)\b",
        r"\$_(GET|POST|REQUEST|COOKIE|SERVER)\b",
        r"\bprocess\.env\b",
        r"\bSystem\.getenv\b",
        r"\bgetenv\s*\(",
        r"\bscanf\s*\(",
        r"\bargv\b",
        r"\bConsole\.ReadLine\b",
        r"\bsys\.argv\b",
        r"\bos\.environ\b",
        r"\bsys\.stdin\b",
        r"\bsocket\.recv\b",
        r"\brequest\.data\b",
        r"\brequest\.body\b",
        r"\brequest\.values\b"
    ]
}

SINK_PATTERNS = {
    "sql": [
        r"\bexecute\(.*\)",
        r"\bexecuteQuery\(.*\)",
        r"\bsqlite3?\.execute\(.*\)",
        r"\bmysql\.execute\(.*\)",
        r"\bprepareStatement\(.*\)",
        r"\bquery\(.*\)",
        r"\bmysql_query\(.*\)",
        r"\bpg_query\(.*\)",
        r"\bcursor\.execute\(.*\)",
        r"\bdb\.exec\(.*\)"
    ],
    "command": [
        r"\bsystem\(.*\)",
        r"\bpopen\(.*\)",
        r"\bRuntime\.getRuntime\(\)\.exec\b",
        r"\bchild_process\.(exec|execSync|spawn)\b",
        r"\bProcess\.Start\b"
    ],
    "xss": [
        r"innerHTML",
        r"document\.write\b",
        r"dangerouslySetInnerHTML",
        r"res\.send\(.*\)",
        r"echo\s+.*\$",
        r"console\.log\("
    ],
    "path": [
        r"\bopen\(.*\)",
        r"\bfile_get_contents\(.*\)",
        r"\breadFile\(.*\)",
        r"\bpath\.join\(.*\)",
        r"\binclude\s*\(|\brequire\s*\("
    ],
    "xxe": [
        r"<!DOCTYPE\s+.*ENTITY",
        r"XMLParser",
        r"DocumentBuilderFactory",
        r"xml\s*\.parse",
        r"load\(\s*['\"]http"
    ],
    "ssrf": [
        r"\brequests\.get\(",
        r"\bfetch\(.*http",
        r"\baxios\(.*http",
        r"\bhttp\.get\(",
        r"\bhttps\.get\("
    ]
}

RULE_PACKS = [
    {
        "name": "Hardcoded Credentials",
        "cwe_id": "CWE-798",
        "owasp_category": "A3: Sensitive Data Exposure",
        "severity": "HIGH",
        "description": "Hardcoded credentials or secret strings detected in source code.",
        "pattern": [
            r"\b(api[_-]?key|secret[_-]?key|access[_-]?key|auth[_-]?token|password|passwd|pwd|token|client_secret|jwt_secret|private_key|github_token|ghp_[A-Za-z0-9_]{36}|azure_client_secret|azure_tenant_id|aws_session_token|aws_secret_access_key|ssh-rsa|ssh-dss)\b\s*[:=]\s*['\"][^'\"]{3,}['\"]",
            r"['\"][^'\"]*\b(api[_-]?key|secret[_-]?key|access[_-]?key|auth[_-]?token|password|passwd|pwd|token|client_secret|jwt_secret|private_key|github_token|ghp_[A-Za-z0-9_]{36}|azure_client_secret|aws_secret_access_key|aws_access_key_id|client[_-]?secret|session[_-]?token|tenant[_-]?id|oauth[_-]?token|bearer_token)\b[^'\"]*['\"]",
            r"\b(?:aws|azure|github|gitlab)[._-]?(?:access[_-]?key|secret[_-]?key|secret|token|api[_-]?key|client[_-]?secret|jwt[_-]?secret|session[_-]?token|tenant[_-]?id)\b",
            r"Bearer\s+[A-Za-z0-9\-_.]{20,}",
            r"BEGIN (RSA )?PRIVATE KEY",
            r"-----BEGIN OPENSSH PRIVATE KEY-----",
            r"\baws_secret_access_key\b",
            r"\bgoogle.?api.?key\b"
        ],
        "confidence_base": 70,
        "fix": "Move credentials to secure storage, environment variables, or a secrets manager.",
        "languages": ["all"],
        "tags": ["secret_detection", "hardcoded_credentials"]
    },
    {
        "name": "Dynamic Code Execution",
        "cwe_id": "CWE-94",
        "owasp_category": "A1: Injection",
        "severity": "HIGH",
        "description": "Dynamic evaluation of code is used with potentially attacker-controlled data.",
        "pattern": [
            r"\beval\s*\(",
            r"\bexec\s*\(",
            r"\bcompile\s*\(",
            r"\bnew\s+Function\s*\(",
            r"\bFunction\s*\(",
            r"\bphp\s+eval\s*\("
        ],
        "confidence_base": 60,
        "fix": "Avoid eval/exec/compile/new Function with untrusted input. Use explicit parsing or safer constructs.",
        "languages": ["all"],
        "tags": ["dynamic_code", "eval", "code_injection"]
    },
    {
        "name": "Generic SQL Injection",
        "cwe_id": "CWE-89",
        "owasp_category": "A1: Injection",
        "severity": "CRITICAL",
        "description": "SQL statements are built using concatenated or interpolated user-controlled input.",
        "pattern": [
            r"(SELECT|INSERT|UPDATE|DELETE|REPLACE).*\+.*(input\(|request\.|\$_(GET|POST|REQUEST)|process\.env|argv)",
            r"f['\"][^'\"]*\{[^}]+\}[^'\"]*\b(SELECT|INSERT|UPDATE|DELETE|REPLACE)\b[^'\"]*['\"]",
            r"f['\"][^'\"]*\b(SELECT|INSERT|UPDATE|DELETE|REPLACE)\b[^'\"]*\{[^}]+\}[^'\"]*['\"]",
            r"['\"][^'\"]*\b(SELECT|INSERT|UPDATE|DELETE|REPLACE)\b[^'\"]*['\"]\s*%\s*[^;\n]+",
            r"['\"][^'\"]*\b(SELECT|INSERT|UPDATE|DELETE|REPLACE)\b[^'\"]*['\"]\s*\.format\(",
            r"\b(?:execute|query|mysql_query|pg_query|sqlite3?\.execute|mysql\.execute|cursor\.execute)\(.*(\+|%\s*[^,\)]+|\.format\(|f['\"])",
            r"\b(?:execute|query|mysql_query|pg_query|sqlite3?\.execute|mysql\.execute|cursor\.execute)\(.*\b(?:request\.|\$_(GET|POST|REQUEST)|process\.env|argv)"
        ],
        "context": [
            r"\bexecute\(|\bquery\(|\bprepareStatement\(|\bmysql_query\(|\bpg_query\(|\bdb\.exec\("
        ],
        "confidence_base": 60,
        "fix": "Use parameterized queries, prepared statements, and strict input validation.",
        "languages": ["all"],
        "tags": ["sql_injection", "data_flow"]
    },
    {
        "name": "OS Command Injection",
        "cwe_id": "CWE-78",
        "owasp_category": "A1: Injection",
        "severity": "HIGH",
        "description": "A command execution path uses user-controlled data to build shell commands.",
        "pattern": [
            r"(system|popen|shell_exec|Runtime\.getRuntime\(\)\.exec|child_process\.(exec|execSync|spawn)|Process\.Start)\(.*(input\(|request\.|\$_(GET|POST|REQUEST)|process\.env|argv|\w+)\)",
            r"(system|popen|shell_exec|Runtime\.getRuntime\(\)\.exec|child_process\.(exec|execSync|spawn)|Process\.Start)\(.*\+.*"
        ],
        "context": SINK_PATTERNS["command"],
        "confidence_base": 55,
        "fix": "Avoid shelling out with raw user input. Use safe APIs or strict argument validation.",
        "languages": ["all"],
        "tags": ["command_injection", "data_flow"]
    },
    {
        "name": "Cross Site Scripting",
        "cwe_id": "CWE-79",
        "owasp_category": "A7: Cross-Site Scripting (XSS)",
        "severity": "MEDIUM",
        "description": "User-controlled content flows into HTML document creation without sanitization.",
        "pattern": [
            r"(innerHTML|document\.write|document\.writeln|dangerouslySetInnerHTML|res\.send|echo\s+.*\$|print\s+.*\$|window\.location\s*=)",
            r"\b(appendChild|insertAdjacentHTML)\("
        ],
        "confidence_base": 50,
        "fix": "Sanitize or escape untrusted data before rendering it in a browser context.",
        "languages": ["all"],
        "tags": ["xss", "data_flow"]
    },
    {
        "name": "Path Traversal",
        "cwe_id": "CWE-22",
        "owasp_category": "A5: Broken Access Control",
        "severity": "HIGH",
        "description": "File or path operations may use unvalidated relative or user-controlled path data.",
        "pattern": [
            r"(\.\./|\.\.\\|file_get_contents|open\(|readFile\(|include\(|require\().*(\+|\$|request\.|_FILES|argv)",
            r"\bpath\.normalize\(|realpath\(.*\)"
        ],
        "confidence_base": 55,
        "fix": "Validate and normalize file paths. Restrict file access to safe directories.",
        "languages": ["all"],
        "tags": ["path_traversal"]
    },
    {
        "name": "Insecure Deserialization",
        "cwe_id": "CWE-502",
        "owasp_category": "A8: Insecure Deserialization",
        "severity": "HIGH",
        "description": "Deserialization APIs are used on untrusted data sources.",
        "pattern": [
            r"\b(unserialize|pickle\.loads|JSON\.parse|xml\s*\.parse|deserialize)\(.*(request\.|\$_(GET|POST|REQUEST)|process\.env|argv)",
            r"\b(unserialize|pickle\.loads|JSON\.parse|deserialize)\("
        ],
        "confidence_base": 50,
        "fix": "Avoid deserializing untrusted input or validate it against a strict whitelist.",
        "languages": ["all"],
        "tags": ["serialization", "data_flow"]
    },
    {
        "name": "XML External Entity (XXE)",
        "cwe_id": "CWE-611",
        "owasp_category": "A4: XML External Entities (XXE)",
        "severity": "HIGH",
        "description": "XML processing appears to allow external entity resolution.",
        "pattern": [
            r"<!DOCTYPE\s+.*ENTITY",
            r"DocumentBuilderFactory.*setExpandEntityReferences\(true\)",
            r"xml\s*\.parse\(",
            r"fetch\(.*\.xml"
        ],
        "confidence_base": 50,
        "fix": "Disable external entity processing and validate XML input before parsing.",
        "languages": ["all"],
        "tags": ["xxe"]
    },
    {
        "name": "Server Side Request Forgery",
        "cwe_id": "CWE-918",
        "owasp_category": "A10: Server-Side Request Forgery (SSRF)",
        "severity": "MEDIUM",
        "description": "An external request is constructed with dynamic input that may be attacker-controlled.",
        "pattern": [
            r"(requests\.|fetch\(|axios\(|http\.get\(|https\.get\().*(\+|request\.|\$_(GET|POST|REQUEST)|process\.env|argv)",
            r"\bURL\(|new URL\(.*(request\.|\$_(GET|POST|REQUEST)|process\.env|argv)"
        ],
        "confidence_base": 50,
        "fix": "Validate and sanitize remote URLs. Restrict outbound requests to approved hosts.",
        "languages": ["all"],
        "tags": ["ssrf"]
    },
    {
        "name": "Open Redirect",
        "cwe_id": "CWE-601",
        "owasp_category": "A10: Server-Side Request Forgery (SSRF)",
        "severity": "MEDIUM",
        "description": "Redirect logic forwards user-supplied URLs without validation.",
        "pattern": [
            r"redirect\(.*(\+|request\.|\$_(GET|POST|REQUEST)|process\.env|argv)\)",
            r"window\.location\s*=.*(\+|request\.|\$_(GET|POST|REQUEST)|process\.env|argv)"
        ],
        "confidence_base": 50,
        "fix": "Validate destination URLs and use allowlists for redirects.",
        "languages": ["all"],
        "tags": ["open_redirect"]
    },
    {
        "name": "Insecure Cookie Configuration",
        "cwe_id": "CWE-614",
        "owasp_category": "A6: Security Misconfiguration",
        "severity": "MEDIUM",
        "description": "Cookies are created without secure, HttpOnly, or SameSite protections.",
        "pattern": [
            r"set_cookie\(.*(secure\s*=\s*False|httponly\s*=\s*False|SameSite\s*=\s*None)"
        ],
        "confidence_base": 45,
        "fix": "Set cookies with secure, HttpOnly, and SameSite attributes where appropriate.",
        "languages": ["all"],
        "tags": ["cookie_configuration"]
    },
    {
        "name": "Unsafe Temporary File Usage",
        "cwe_id": "CWE-377",
        "owasp_category": "A6: Security Misconfiguration",
        "severity": "LOW",
        "description": "Temporary files are used without safe permissions or secure cleanup.",
        "pattern": [
            r"\btempfile\.NamedTemporaryFile\b",
            r"\bmktemp\b",
            r"\btmpnam\b"
        ],
        "confidence_base": 40,
        "fix": "Use secure temporary file APIs and avoid predictable filenames.",
        "languages": ["all"],
        "tags": ["temp_file"]
    },
    {
        "name": "Weak Cryptography",
        "cwe_id": "CWE-327",
        "owasp_category": "A3: Sensitive Data Exposure",
        "severity": "MEDIUM",
        "description": "Weak or obsolete cryptographic algorithms are used.",
        "pattern": [
            r"\b(MD5|SHA1|DES|RC4|MD4|md5|sha1|des|rc4)\b",
            r"\byaml\.load\b",
            r"\bmarshal\.loads\b",
            r"\bpickle\.loads\b"
        ],
        "confidence_base": 45,
        "fix": "Use modern cryptography libraries and algorithms like AES-GCM or SHA-256.",
        "languages": ["all"],
        "tags": ["weak_crypto"]
    },
    {
        "name": "Weak Random Number Generation",
        "cwe_id": "CWE-330",
        "owasp_category": "A3: Sensitive Data Exposure",
        "severity": "LOW",
        "description": "Predictable or weak random number generation is used for security-sensitive operations.",
        "pattern": [
            r"\bMath\.random\b",
            r"\brand\(\)\b",
            r"\brandom\.randint\b",
            r"\bsrand\b",
            r"\bRandom\.Random\b"
        ],
        "confidence_base": 40,
        "fix": "Use cryptographically secure random number generators for security-dependent data.",
        "languages": ["all"],
        "tags": ["weak_random"]
    }
]


def detect_source_language(source_code, filename=None):
    if not source_code:
        return "Unknown", 0

    candidate_scores = defaultdict(int)
    candidate_hits = defaultdict(int)
    normalized = source_code

    if filename:
        ext = os.path.splitext(filename)[1].lower()
        preferred = LANGUAGE_EXTENSIONS.get(ext)
        if preferred:
            candidate_scores[preferred] += 60
            candidate_hits[preferred] += 1

    for language, patterns in LANGUAGE_HINTS.items():
        for pattern in patterns:
            if safe_search(pattern, normalized, re.IGNORECASE):
                candidate_scores[language] += 15
                candidate_hits[language] += 1

    if not candidate_scores:
        return "Unknown", 10

    best_language, score = max(candidate_scores.items(), key=lambda item: item[1])
    if best_language == "sql" and len(candidate_scores) > 1:
        non_sql_candidates = [(lang, sc) for lang, sc in candidate_scores.items() if lang != "sql"]
        if non_sql_candidates:
            best_non_sql, non_sql_score = max(non_sql_candidates, key=lambda item: item[1])
            if non_sql_score + 5 >= score:
                best_language, score = best_non_sql, non_sql_score

    hits = candidate_hits.get(best_language, 0)
    if best_language == "python":
        score = max(score, 80 + max(0, hits - 1) * 10)
    else:
        score = max(score, 20 + hits * 16)
    if hits > 0:
        score = max(score, 50)
    score = min(100, score)
    human_name = LANGUAGE_NAMES.get(best_language, best_language.title())

    return human_name, score


def normalize_strings(source_code):
    source_code = safe_sub(r"('''|\"\"\")(?:.|\n)*?\1", '"STR"', source_code)
    source_code = safe_sub(r"(')(?:\\.|[^\\'])*\1", '"STR"', source_code)
    source_code = safe_sub(r'(")(?:\\.|[^\\"])*\1', '"STR"', source_code)
    return source_code


def remove_comments(source_code, language):
    patterns = []
    if language in ["php", "java", "javascript", "typescript", "c", "c++", "c#", "go", "rust", "nodejs"]:
        patterns.extend([
            r"//.*?$",
            r"/\*.*?\*/"
        ])

    if language == "python":
        patterns.extend([
            r"#.*?$",
            r"'''(?:.|\n)*?'''",
            r'"""(?:.|\n)*?"""'
        ])

    if language == "php":
        patterns.append(r"#.*?$")

    if not patterns:
        patterns.append(r"//.*?$")
        patterns.append(r"/\*.*?\*/")

    combined = "|".join(f"({pattern})" for pattern in patterns)
    return safe_sub(combined, "", source_code, flags=re.MULTILINE | re.DOTALL)


def normalize_source_text(source_code, language):
    if not isinstance(source_code, str):
        source_code = str(source_code)

    source_code = source_code.encode("utf-8", errors="ignore").decode("utf-8", errors="ignore")
    source_code = normalize_strings(source_code)
    source_code = remove_comments(source_code, language)
    source_code = safe_sub(r"\s+", " ", source_code)
    return source_code.strip()


def tokenize_source(source_code):
    tokens = safe_findall(r"[A-Za-z_]\w*|\d+\.\d+|\d+|==|!=|<=|>=|->|::|\+\+|--|&&|\|\||[^\s\w]", source_code)
    return [token for token in tokens if token.strip()]


def extract_assigned_variable(line):
    match = safe_match(r"^\s*(?:var\s+|let\s+|const\s+|String\s+|int\s+|char\s+|bool\s+|float\s+|double\s+|auto\s+|const\s+)?\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)", line)
    if match:
        return match.group(1), match.group(2).strip()

    php_match = safe_match(r"^\s*\$([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)", line)
    if php_match:
        return php_match.group(1), php_match.group(2).strip()

    return None, None


def find_tainted_variables(source_code, language):
    source = source_code
    tainted = set()
    assignments = {}

    for line in source.split("\n"):
        var_name, expression = extract_assigned_variable(line)
        if var_name:
            assignments[var_name] = expression

        for pattern in TAINT_SOURCE_PATTERNS.get(language, TAINT_SOURCE_PATTERNS["generic"]):
            if safe_search(pattern, line, re.IGNORECASE):
                if var_name:
                    tainted.add(var_name)
                else:
                    words = safe_findall(r"[A-Za-z_][A-Za-z0-9_]*", line)
                    for word in words:
                        if word not in ["if", "for", "while", "return", "switch"]:
                            tainted.add(word)

    changed = True
    while changed:
        changed = False
        for var_name, expression in assignments.items():
            if var_name in tainted:
                continue
            for taint in list(tainted):
                if safe_search(rf"\b{re.escape(taint)}\b", expression):
                    tainted.add(var_name)
                    changed = True
                    break

    return tainted


def extract_full_name(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        value_name = extract_full_name(node.value)
        if value_name:
            return f"{value_name}.{node.attr}"
        return node.attr
    return None


PYTHON_TAINT_SOURCE_NAMES = {
    "sys.argv",
    "os.environ",
    "sys.stdin"
}

PYTHON_TAINT_SOURCE_ATTRIBUTES = {
    "request.args",
    "request.form",
    "request.values",
    "request.json",
    "request.data",
    "request.body",
    "socket.recv",
    "socket.recvfrom",
    "socket.recvmsg",
    "sys.stdin.read",
    "sys.stdin.readline",
    "os.getenv",
    "getenv",
    "input"
}

PYTHON_AST_SINKS = {
    "eval": {
        "name": "Dynamic Code Execution",
        "cwe_id": "CWE-94",
        "owasp_category": "A1: Injection",
        "severity": "HIGH",
        "description": "Dynamic evaluation of code is executed on attacker-controlled data.",
        "fix": "Avoid eval/exec/compile with untrusted input. Use safe parsing or explicit logic."
    },
    "exec": {
        "name": "Dynamic Code Execution",
        "cwe_id": "CWE-94",
        "owasp_category": "A1: Injection",
        "severity": "HIGH",
        "description": "Dynamic evaluation of code is executed on attacker-controlled data.",
        "fix": "Avoid eval/exec/compile with untrusted input. Use safe parsing or explicit logic."
    },
    "compile": {
        "name": "Dynamic Code Execution",
        "cwe_id": "CWE-94",
        "owasp_category": "A1: Injection",
        "severity": "HIGH",
        "description": "Dynamic evaluation of code is executed on attacker-controlled data.",
        "fix": "Avoid eval/exec/compile with untrusted input. Use safe parsing or explicit logic."
    },
    "os.system": {
        "name": "OS Command Injection",
        "cwe_id": "CWE-78",
        "owasp_category": "A1: Injection",
        "severity": "HIGH",
        "description": "A shell command is executed with attacker-controlled data.",
        "fix": "Avoid shell execution of untrusted input and use safer APIs."
    },
    "subprocess.Popen": {
        "name": "OS Command Injection",
        "cwe_id": "CWE-78",
        "owasp_category": "A1: Injection",
        "severity": "HIGH",
        "description": "A shell command is executed with attacker-controlled data.",
        "fix": "Avoid shell execution of untrusted input and use safer APIs."
    },
    "subprocess.call": {
        "name": "OS Command Injection",
        "cwe_id": "CWE-78",
        "owasp_category": "A1: Injection",
        "severity": "HIGH",
        "description": "A shell command is executed with attacker-controlled data.",
        "fix": "Avoid shell execution of untrusted input and use safer APIs."
    },
    "subprocess.run": {
        "name": "OS Command Injection",
        "cwe_id": "CWE-78",
        "owasp_category": "A1: Injection",
        "severity": "HIGH",
        "description": "A shell command is executed with attacker-controlled data.",
        "fix": "Avoid shell execution of untrusted input and use safer APIs."
    },
    "subprocess.check_output": {
        "name": "OS Command Injection",
        "cwe_id": "CWE-78",
        "owasp_category": "A1: Injection",
        "severity": "HIGH",
        "description": "A shell command is executed with attacker-controlled data.",
        "fix": "Avoid shell execution of untrusted input and use safer APIs."
    },
    "subprocess.check_call": {
        "name": "OS Command Injection",
        "cwe_id": "CWE-78",
        "owasp_category": "A1: Injection",
        "severity": "HIGH",
        "description": "A shell command is executed with attacker-controlled data.",
        "fix": "Avoid shell execution of untrusted input and use safer APIs."
    },
    "pickle.loads": {
        "name": "Insecure Deserialization",
        "cwe_id": "CWE-502",
        "owasp_category": "A8: Insecure Deserialization",
        "severity": "HIGH",
        "description": "Deserialization is performed on attacker-controlled data.",
        "fix": "Avoid deserializing untrusted data or validate it strictly."
    },
    "yaml.load": {
        "name": "Insecure Deserialization",
        "cwe_id": "CWE-502",
        "owasp_category": "A8: Insecure Deserialization",
        "severity": "HIGH",
        "description": "Deserialization is performed on attacker-controlled data.",
        "fix": "Avoid deserializing untrusted data or validate it strictly."
    },
    "yaml.full_load": {
        "name": "Insecure Deserialization",
        "cwe_id": "CWE-502",
        "owasp_category": "A8: Insecure Deserialization",
        "severity": "HIGH",
        "description": "Deserialization is performed on attacker-controlled data.",
        "fix": "Avoid deserializing untrusted data or validate it strictly."
    },
    "open": {
        "name": "Path Traversal",
        "cwe_id": "CWE-22",
        "owasp_category": "A5: Broken Access Control",
        "severity": "HIGH",
        "description": "File system access is performed with attacker-controlled path data.",
        "fix": "Validate and normalize file paths. Restrict access to safe directories."
    },
    "execute": {
        "name": "SQL Injection",
        "cwe_id": "CWE-89",
        "owasp_category": "A1: Injection",
        "severity": "CRITICAL",
        "description": "A database query is executed with attacker-controlled input.",
        "fix": "Use parameterized queries and prepared statements."
    },
    "executemany": {
        "name": "SQL Injection",
        "cwe_id": "CWE-89",
        "owasp_category": "A1: Injection",
        "severity": "CRITICAL",
        "description": "A database query is executed with attacker-controlled input.",
        "fix": "Use parameterized queries and prepared statements."
    },
    "render_template_string": {
        "name": "Cross Site Scripting",
        "cwe_id": "CWE-79",
        "owasp_category": "A7: Cross-Site Scripting (XSS)",
        "severity": "MEDIUM",
        "description": "A template is rendered using attacker-controlled input.",
        "fix": "Escape or sanitize untrusted content before rendering."
    },
    "requests.get": {
        "name": "Server Side Request Forgery",
        "cwe_id": "CWE-918",
        "owasp_category": "A10: SSRF",
        "severity": "MEDIUM",
        "description": "An external request is built using attacker-controlled input.",
        "fix": "Validate remote URLs and restrict outbound hosts."
    },
    "requests.post": {
        "name": "Server Side Request Forgery",
        "cwe_id": "CWE-918",
        "owasp_category": "A10: SSRF",
        "severity": "MEDIUM",
        "description": "An external request is built using attacker-controlled input.",
        "fix": "Validate remote URLs and restrict outbound hosts."
    },
    "urllib.request.urlopen": {
        "name": "Server Side Request Forgery",
        "cwe_id": "CWE-918",
        "owasp_category": "A10: SSRF",
        "severity": "MEDIUM",
        "description": "An external request is built using attacker-controlled input.",
        "fix": "Validate remote URLs and restrict outbound hosts."
    },
    "urllib.request.Request": {
        "name": "Server Side Request Forgery",
        "cwe_id": "CWE-918",
        "owasp_category": "A10: SSRF",
        "severity": "MEDIUM",
        "description": "An external request is built using attacker-controlled input.",
        "fix": "Validate remote URLs and restrict outbound hosts."
    }
}


def is_python_taint_source_expr(node):
    if isinstance(node, ast.Call):
        func_name = extract_full_name(node.func)
        if func_name in {"input", "os.getenv", "getenv", "socket.recv", "socket.recvfrom", "socket.recvmsg", "sys.stdin.read", "sys.stdin.readline"}:
            return f"{func_name}()"
        if func_name in {"request.get_json", "request.get_data", "request.json", "request.values", "request.form", "request.args", "request.body"}:
            return func_name
        if func_name in PYTHON_TAINT_SOURCE_ATTRIBUTES:
            return func_name
    full_name = extract_full_name(node)
    if full_name in PYTHON_TAINT_SOURCE_NAMES or full_name in PYTHON_TAINT_SOURCE_ATTRIBUTES:
        return full_name
    return None


def find_context_matches(source_code, patterns):
    evidence = []
    for pattern in patterns:
        for match in safe_finditer(pattern, source_code, re.IGNORECASE | re.DOTALL):
            snippet = match.group(0).strip()
            if snippet:
                line = source_code.count("\n", 0, match.start()) + 1
                evidence.append({
                    "snippet": snippet,
                    "line": line,
                    "pattern": pattern
                })
    return evidence


def get_line_snippet(source_lines, line):
    if not line or line < 1 or line > len(source_lines):
        return ""
    return source_lines[line - 1].strip()


def find_python_ast_findings(source_code):
    try:
        tree = ast.parse(source_code)
    except Exception:
        return []

    source_lines = source_code.splitlines()

    class PythonTaintAnalyzer(ast.NodeVisitor):
        def __init__(self):
            self.tainted_vars = set()
            self.taint_origin = {}
            self.findings = []

        def mark_tainted(self, name, sources):
            if not name or not sources:
                return
            if name not in self.taint_origin:
                self.taint_origin[name] = " -> ".join(dict.fromkeys(sources))
            self.tainted_vars.add(name)

        def get_target_names(self, target):
            targets = []
            if isinstance(target, ast.Name):
                targets.append(target.id)
            elif isinstance(target, ast.Attribute):
                full = extract_full_name(target)
                if full:
                    targets.append(full)
            elif isinstance(target, (ast.Tuple, ast.List)):
                for elt in target.elts:
                    targets.extend(self.get_target_names(elt))
            elif isinstance(target, ast.Subscript):
                targets.extend(self.get_target_names(target.value))
            return targets

        def expr_taint_sources(self, node):
            sources = []
            if node is None:
                return sources

            direct = is_python_taint_source_expr(node)
            if direct:
                sources.append(direct)

            if isinstance(node, ast.Name):
                origin = self.taint_origin.get(node.id)
                if origin:
                    sources.append(origin)
                return list(dict.fromkeys(sources))

            if isinstance(node, ast.Attribute):
                full_name = extract_full_name(node)
                origin = self.taint_origin.get(full_name)
                if origin:
                    sources.append(origin)
                sources.extend(self.expr_taint_sources(node.value))
                return list(dict.fromkeys(sources))

            if isinstance(node, ast.Subscript):
                sources.extend(self.expr_taint_sources(node.value))
                sources.extend(self.expr_taint_sources(node.slice))
                return list(dict.fromkeys(sources))

            if isinstance(node, ast.Call):
                func_source = self.expr_taint_sources(node.func)
                if func_source:
                    sources.extend(func_source)
                foreach = []
                for arg in node.args:
                    foreach.extend(self.expr_taint_sources(arg))
                for kw in node.keywords:
                    foreach.extend(self.expr_taint_sources(kw.value))
                sources.extend(foreach)
                return list(dict.fromkeys(sources))

            if isinstance(node, ast.Dict):
                for key in node.keys:
                    sources.extend(self.expr_taint_sources(key))
                for value in node.values:
                    sources.extend(self.expr_taint_sources(value))
                return list(dict.fromkeys(sources))

            if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
                for elt in node.elts:
                    sources.extend(self.expr_taint_sources(elt))
                return list(dict.fromkeys(sources))

            if isinstance(node, ast.BinOp) or isinstance(node, ast.BoolOp) or isinstance(node, ast.Compare) or isinstance(node, ast.IfExp) or isinstance(node, ast.JoinedStr):
                for child in ast.iter_child_nodes(node):
                    sources.extend(self.expr_taint_sources(child))
                return list(dict.fromkeys(sources))

            return list(dict.fromkeys([s for s in sources if s]))

        def get_python_sink_info(self, node):
            function_name = extract_full_name(node.func)
            if not function_name:
                return None, None
            for sink_name, sink_meta in PYTHON_AST_SINKS.items():
                if function_name == sink_name or function_name.endswith(f".{sink_name}"):
                    return sink_meta, function_name
            return None, None

        def visit_Assign(self, node):
            sources = self.expr_taint_sources(node.value)
            target_names = []
            for target in node.targets:
                target_names.extend(self.get_target_names(target))
            for name in target_names:
                self.mark_tainted(name, sources)
            self.generic_visit(node)

        def visit_AnnAssign(self, node):
            sources = self.expr_taint_sources(node.value)
            target_names = self.get_target_names(node.target)
            for name in target_names:
                self.mark_tainted(name, sources)
            self.generic_visit(node)

        def visit_AugAssign(self, node):
            sources = self.expr_taint_sources(node.value)
            target_names = self.get_target_names(node.target)
            for name in target_names:
                self.mark_tainted(name, sources)
            self.generic_visit(node)

        def visit_Call(self, node):
            sink_info, call_name = self.get_python_sink_info(node)
            if sink_info:
                sources = []
                for arg in node.args:
                    sources.extend(self.expr_taint_sources(arg))
                for kw in node.keywords:
                    sources.extend(self.expr_taint_sources(kw.value))
                sources = list(dict.fromkeys([s for s in sources if s]))
                if sources:
                    line = getattr(node, "lineno", None)
                    snippet = get_line_snippet(source_lines, line)
                    self.findings.append(build_finding(
                        sink_info,
                        [{"snippet": snippet, "line": line, "pattern": call_name}],
                        [],
                        "Python",
                        line=line,
                        source="; ".join(sources),
                        sink=call_name,
                        taint_path="; ".join(sources),
                        pattern_type="ast"
                    ))
            self.generic_visit(node)

    analyzer = PythonTaintAnalyzer()
    analyzer.visit(tree)
    return analyzer.findings


def calculate_rule_confidence(rule, evidence_matches, taint_matches):
    confidence = rule.get("confidence_base", 40)
    confidence += min(40, len(evidence_matches) * 8)
    confidence += min(20, len(taint_matches) * 5)
    confidence = min(100, max(10, int(confidence)))
    return confidence


def calculate_risk(severity, confidence):
    severity_map = {
        "CRITICAL": 95,
        "HIGH": 75,
        "MEDIUM": 55,
        "LOW": 35,
        "INFO": 20
    }
    impact = severity_map.get(severity.upper(), 50)
    likelihood = min(100, confidence + 10)
    return int(round((impact * 0.45) + (confidence * 0.35) + (likelihood * 0.2)))


def build_finding(rule, evidence_matches, taint_matches, language, line=None, source=None, sink=None, taint_path=None, pattern_type=None):
    confidence = calculate_rule_confidence(rule, evidence_matches, taint_matches)
    risk = calculate_risk(rule.get("severity", "MEDIUM"), confidence)
    evidence = []
    if evidence_matches:
        evidence.extend(evidence_matches)
    if taint_matches:
        evidence.extend(taint_matches)

    evidence = [normalize_evidence_item(item) for item in evidence]
    if line is None and evidence:
        first_line = evidence[0].get("line")
        if isinstance(first_line, int):
            line = first_line

    finding = {
        "cwe_id": rule.get("cwe_id"),
        "owasp_category": rule.get("owasp_category", "Unknown"),
        "severity": rule.get("severity", "MEDIUM"),
        "confidence": confidence,
        "risk": risk,
        "likelihood": min(100, confidence + 10),
        "impact": calculate_risk(rule.get("severity", "MEDIUM"), confidence),
        "description": rule.get("description", ""),
        "finding": rule.get("name"),
        "matched_rule": rule.get("name"),
        "evidence": evidence,
        "fix": rule.get("fix", ""),
        "language": language,
        "occurrence_count": 1
    }

    if line is not None:
        finding["line"] = line
    if source:
        finding["source"] = source
    if sink:
        finding["sink"] = sink
    if taint_path:
        finding["taint_path"] = taint_path
    if pattern_type:
        finding["pattern_type"] = pattern_type

    return finding


def merge_duplicate_findings(findings):
    merged = {}
    for finding in findings:
        key = (
            finding.get("cwe_id"),
            finding.get("finding"),
            finding.get("line")
        )
        if key in merged:
            existing = merged[key]
            existing["occurrence_count"] += 1
            existing["confidence"] = max(existing["confidence"], finding.get("confidence", 0))
            existing["risk"] = max(existing["risk"], finding.get("risk", 0))
            evidence_set = set()
            merged_evidence = []
            for evidence_item in existing.get("evidence", []) + finding.get("evidence", []):
                normalized = normalize_evidence_item(evidence_item)
                key_evidence = (
                    normalized.get("snippet"),
                    normalized.get("line"),
                    normalized.get("pattern")
                )
                if key_evidence not in evidence_set:
                    evidence_set.add(key_evidence)
                    merged_evidence.append(normalized)
            existing["evidence"] = merged_evidence
            existing["matched_rule"] = ", ".join(dict.fromkeys(
                safe_regex_text(existing.get("matched_rule", "")).split(", ")
                + safe_regex_text(finding.get("matched_rule", "")).split(", ")
            ))
        else:
            merged[key] = finding.copy()
    return list(merged.values())


ENGINE_ERROR_LOG = []

def _log_engine_error(context, exc):
    try:
        ENGINE_ERROR_LOG.append({
            "context": safe_regex_text(context),
            "error": safe_regex_text(str(exc))
        })
    except Exception:
        pass


def _match_to_text(m):
    if isinstance(m, str):
        return m
    if isinstance(m, dict):
        values = []
        for key in ["evidence", "finding", "description", "snippet"]:
            value = m.get(key)
            if isinstance(value, str):
                values.append(value)
            elif value is not None:
                values.append(safe_regex_text(value))
        return " ".join(values)
    return safe_regex_text(m)


def normalize_evidence_item(item):
    if not isinstance(item, dict):
        return {
            "snippet": safe_regex_text(item),
            "line": None,
            "pattern": ""
        }

    snippet = item.get("snippet")
    if snippet is None:
        snippet = item.get("evidence")
    return {
        "snippet": safe_regex_text(snippet),
        "line": item.get("line") if isinstance(item.get("line"), int) else None,
        "pattern": safe_regex_text(item.get("pattern", ""))
    }


def find_matching_rules(source_code, normalized_source, language, tainted_variables):
    findings = []
    for rule in RULE_PACKS:
        try:
            languages = rule.get("languages", ["all"])
            if "all" not in languages and language.lower() not in languages:
                continue

            evidence_matches = []
            for pattern in rule.get("pattern", []):
                matches = find_context_matches(source_code, [pattern])
                if matches:
                    evidence_matches.extend(matches)

            for context_pattern in rule.get("context", []):
                matches = find_context_matches(source_code, [context_pattern])
                if matches:
                    evidence_matches.extend(matches)

            taint_matches = []
            tags = rule.get("tags", [])
            if tags and any(tag in ["data_flow", "sql_injection", "command_injection", "xss", "serialization"] for tag in tags):
                relevant_sinks = []
                if "sql_injection" in tags:
                    relevant_sinks.extend(SINK_PATTERNS.get("sql", []))
                if "command_injection" in tags:
                    relevant_sinks.extend(SINK_PATTERNS.get("command", []))
                if "xss" in tags:
                    relevant_sinks.extend(SINK_PATTERNS.get("xss", []))
                if "serialization" in tags:
                    relevant_sinks.extend([])
                if not relevant_sinks and "data_flow" in tags and not any(tag in ["sql_injection", "command_injection", "xss", "serialization"] for tag in tags):
                    relevant_sinks.extend(SINK_PATTERNS.get("sql", []) + SINK_PATTERNS.get("command", []))
                for sink_patterns in relevant_sinks:
                    taint_matches.extend(find_context_matches(source_code, [sink_patterns]))
                filtered = []
                for m in taint_matches:
                    text = _match_to_text(m)
                    if any(safe_search(rf"\b{re.escape(var)}\b", text, re.IGNORECASE) for var in tainted_variables):
                        filtered.append(m)
                taint_matches = filtered

            if not evidence_matches and not taint_matches:
                continue

            findings.append(build_finding(rule, evidence_matches, taint_matches, language))
        except Exception as exc:
            _log_engine_error(f"find_matching_rules rule={rule.get('name')}", exc)
            continue

    try:
        return merge_duplicate_findings(findings)
    except Exception:
        return findings


def _is_python_parseable(source_code):
    try:
        ast.parse(source_code)
        return True
    except Exception:
        return False


def _run_hybrid_cwe_analysis(source_code, language=None, include_ast=True, strict=False):
    language_key = language.lower() if language else "unknown"
    normalized_source = normalize_source_text(source_code, language_key)
    tokenize_source(normalized_source)
    tainted_variables = find_tainted_variables(normalized_source, language_key)
    findings = find_matching_rules(source_code, normalized_source, language_key, tainted_variables)
    if include_ast and (language_key == "python" or _is_python_parseable(source_code)):
        if strict:
            findings.extend(find_python_ast_findings(source_code))
        else:
            try:
                findings.extend(find_python_ast_findings(source_code))
            except Exception:
                pass
    if strict:
        return merge_duplicate_findings(findings)
    try:
        return merge_duplicate_findings(findings)
    except Exception as exc:
        _log_engine_error("merge_duplicate_findings", exc)
        return findings


def run_hybrid_cwe_analysis(source_code, language=None):
    """Backward-compatible list API; errors remain contained for legacy callers."""
    try:
        return _run_hybrid_cwe_analysis(source_code, language)
    except Exception as exc:
        _log_engine_error("run_hybrid_cwe_analysis", exc)
        return []


def analyze_source_code(source_code, filename=None):
    """Return CWE findings together with an explicit analysis completion state."""
    if not isinstance(source_code, str) or not source_code.strip():
        return {
            "status": "empty_input",
            "language": "Unknown",
            "language_confidence": 0,
            "findings": [],
            "message": "No source code was provided.",
        }

    try:
        language_name, language_confidence = detect_source_language(source_code, filename)
    except Exception as exc:
        _log_engine_error("detect_source_language", exc)
        return {
            "status": "failed",
            "language": "Unknown",
            "language_confidence": 0,
            "findings": [],
            "message": "Source language detection failed.",
        }

    language_key = str(language_name or "Unknown").lower()
    supported_languages = {name.lower() for name in LANGUAGE_NAMES.values()}
    if language_key not in supported_languages:
        return {
            "status": "unsupported_language",
            "language": language_name or "Unknown",
            "language_confidence": language_confidence,
            "findings": [],
            "message": "The source language could not be identified as supported by this analyzer.",
        }

    parse_error = None
    include_ast = True
    if language_key == "python":
        try:
            ast.parse(source_code)
        except (SyntaxError, ValueError) as exc:
            parse_error = type(exc).__name__
            include_ast = False

    try:
        findings = _run_hybrid_cwe_analysis(
            source_code,
            language_name,
            include_ast=include_ast,
            strict=True,
        )
    except Exception as exc:
        _log_engine_error("analyze_source_code", exc)
        return {
            "status": "failed",
            "language": language_name,
            "language_confidence": language_confidence,
            "findings": [],
            "message": "CWE analysis could not be completed.",
        }

    status = "partial" if parse_error else "complete"
    return {
        "status": status,
        "language": language_name,
        "language_confidence": language_confidence,
        "findings": sorted(findings, key=_severity_sort_key),
        "parse_error": parse_error,
        "message": (
            "Python parsing failed; pattern analysis completed on the available source text."
            if parse_error
            else "CWE analysis completed using the configured rules."
        ),
    }

# ==========================================================
# EXPLOIT DB SEARCH
# ==========================================================

def search_exploit_db(cve_id):

    base_path = os.path.dirname(
        os.path.abspath(__file__)
    )

    json_path = os.path.join(
        base_path,
        "exploit_db.json"
    )

    if not os.path.exists(json_path):
        return []

    try:

        with open(
            json_path,
            "r",
            encoding="utf-8"
        ) as f:

            exploits = json.load(f)

    except Exception:

        return []

    results = []

    cve_id_lower = cve_id.lower()

    cve_num_match = re.search(
        r"\d+-\d+",
        cve_id
    )

    for exp in exploits:

        description = str(
            exp.get("description", "")
        ).lower()

        if cve_id_lower in description:

            results.append(exp)

        elif (
            cve_num_match
            and cve_num_match.group(0)
            in description
        ):

            results.append(exp)

    unique_results = {
        v["id"]: v
        for v in results
    }.values()

    return list(unique_results)


# ==========================================================
# NVD FETCHER
# ==========================================================

NVD_API_SOURCE = "NVD CVE API 2.0"
NVD_CVE_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_PAGE_SIZE = 2000
_CVE_ID_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
_CPE_UNRESERVED = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._")
_CPE_PUNCTUATION = frozenset("!\"#$%&'()+,/:;<=>@[\\]^`{|}~")
_CPE_ESCAPABLE = _CPE_PUNCTUATION | frozenset("\\?*")
_CPE_LANGUAGE_PATTERN = re.compile(r"^(?:[A-Za-z]{2,3}(?:-(?:[A-Za-z]{2}|[0-9]{3}))?|[*-])$")


def _valid_cpe_attribute(value):
    """Validate one CPE 2.3 formatted-string attribute against the ABNF."""
    if value in {"*", "-"}:
        return True
    if not value:
        return False

    tokens = []
    index = 0
    while index < len(value):
        char = value[index]
        if char == "\\":
            if index + 1 >= len(value) or value[index + 1] not in _CPE_ESCAPABLE:
                return False
            tokens.append(("quoted", value[index + 1]))
            index += 2
        elif char in "?*":
            tokens.append(("special", char))
            index += 1
        elif char in _CPE_UNRESERVED:
            tokens.append(("core", char))
            index += 1
        else:
            # This rejects unescaped whitespace, punctuation, controls, and non-ASCII.
            return False

    core_indexes = [i for i, (kind, _) in enumerate(tokens) if kind != "special"]
    if not core_indexes:
        return False

    first_core, last_core = core_indexes[0], core_indexes[-1]
    prefix = [char for kind, char in tokens[:first_core]]
    suffix = [char for kind, char in tokens[last_core + 1:]]

    def valid_special_run(run):
        return not run or all(char == "?" for char in run) or run == ["*"]

    return (
        valid_special_run(prefix)
        and valid_special_run(suffix)
        and all(kind != "special" for kind, _ in tokens[first_core:last_core + 1])
    )


def _is_valid_cpe_23(value):
    """Validate a CPE 2.3 formatted string without performing CPE matching."""
    if not isinstance(value, str) or value[:8].lower() != "cpe:2.3:":
        return False

    fields = []
    current = []
    body = value[8:]
    index = 0
    while index < len(body):
        char = body[index]
        if char == "\\":
            if index + 1 >= len(body) or body[index + 1] not in _CPE_ESCAPABLE:
                return False
            current.extend((char, body[index + 1]))
            index += 2
        elif char == ":":
            fields.append("".join(current))
            current = []
            index += 1
        else:
            current.append(char)
            index += 1
    fields.append("".join(current))

    # part plus the ten remaining attributes, in the specification's fixed order.
    if len(fields) != 11 or any(not field for field in fields):
        return False
    if fields[0].lower() not in {"a", "h", "o", "*", "-"}:
        return False
    if not all(_valid_cpe_attribute(field) for field in fields[1:]):
        return False
    return bool(_CPE_LANGUAGE_PATTERN.fullmatch(fields[6]))


def _nvd_result(status, records=None, total_results=None, received_count=0, error=None, complete=False, **metadata):
    return {
        "status": status,
        "records": records or [],
        "total_results": total_results,
        "received_count": received_count,
        "source": NVD_API_SOURCE,
        "error": error,
        "complete": bool(complete),
        "retrieved_at_utc": datetime.now(timezone.utc).isoformat(),
        "retrieval_mode": "live",
        **metadata,
    }


def _nvd_cvss_score(metrics):
    """Keep the existing V3.1 then V2 selection policy, without inventing zero."""
    for key in ("cvssMetricV31", "cvssMetricV2"):
        metric_rows = metrics.get(key)
        if not isinstance(metric_rows, list) or not metric_rows:
            continue
        first = metric_rows[0]
        if not isinstance(first, dict):
            continue
        cvss_data = first.get("cvssData")
        if not isinstance(cvss_data, dict):
            continue
        score = cvss_data.get("baseScore")
        if isinstance(score, bool):
            continue
        try:
            score = float(score)
        except (TypeError, ValueError, OverflowError):
            continue
        if math.isfinite(score) and 0.0 <= score <= 10.0:
            return score
    return None


def _nvd_cvss_details(metrics):
    """Return details using the legacy V3.1-then-V2 score-selection policy."""
    for key, version in (("cvssMetricV31", "3.1"), ("cvssMetricV2", "2.0")):
        rows = metrics.get(key)
        if not isinstance(rows, list) or not rows:
            continue
        row = rows[0]
        if not isinstance(row, dict) or not isinstance(row.get("cvssData"), dict):
            continue
        data = row["cvssData"]
        score = data.get("baseScore")
        if isinstance(score, bool):
            continue
        try:
            score = float(score)
        except (TypeError, ValueError, OverflowError):
            continue
        if math.isfinite(score) and 0.0 <= score <= 10.0:
            return score, data.get("version") or version, row.get("source"), data.get("vectorString")
    return None, None, None, None


def _nvd_cvss_vectors(metrics):
    """Preserve all source-reported CVSS vectors without changing score selection."""
    vectors = []
    for key, version in (
        ("cvssMetricV40", "4.0"),
        ("cvssMetricV31", "3.1"),
        ("cvssMetricV30", "3.0"),
        ("cvssMetricV2", "2.0"),
    ):
        rows = metrics.get(key)
        if not isinstance(rows, list):
            continue
        for row in rows:
            if not isinstance(row, dict) or not isinstance(row.get("cvssData"), dict):
                continue
            data = row["cvssData"]
            vector = data.get("vectorString")
            if isinstance(vector, str) and vector.strip():
                vectors.append({
                    "version": data.get("version") or version,
                    "source": row.get("source"),
                    "vector": vector,
                })
    return vectors


def _nvd_cpe_matches(configurations):
    """Extract NVD match criteria and version bounds without asserting applicability."""
    matches = []

    def visit(value):
        if isinstance(value, dict):
            criteria = value.get("criteria")
            if isinstance(criteria, str) and criteria.startswith("cpe:2.3:"):
                matches.append({
                    "criteria": criteria,
                    "vulnerable": value.get("vulnerable"),
                    "versionStartIncluding": value.get("versionStartIncluding"),
                    "versionStartExcluding": value.get("versionStartExcluding"),
                    "versionEndIncluding": value.get("versionEndIncluding"),
                    "versionEndExcluding": value.get("versionEndExcluding"),
                    "matchCriteriaId": value.get("matchCriteriaId"),
                })
            for child in value.values():
                visit(child)
        elif isinstance(value, list):
            for child in value:
                visit(child)

    visit(configurations)
    return matches


def _normalize_nvd_record(item):
    cve = item["cve"]
    cve_id = cve["id"].upper()
    metrics = cve.get("metrics") if isinstance(cve.get("metrics"), dict) else {}
    score, cvss_version, cvss_source, cvss_vector = _nvd_cvss_details(metrics)
    cvss_vectors = _nvd_cvss_vectors(metrics)
    descriptions = cve.get("descriptions")
    description = ""
    if isinstance(descriptions, list):
        preferred = [d for d in descriptions if isinstance(d, dict) and isinstance(d.get("value"), str)]
        description = next((d["value"] for d in preferred if d.get("lang") == "en"), preferred[0]["value"] if preferred else "")
    cwes = []
    weaknesses = cve.get("weaknesses")
    if isinstance(weaknesses, list):
        for weakness in weaknesses:
            for description_item in (weakness.get("description", []) if isinstance(weakness, dict) else []):
                value = description_item.get("value") if isinstance(description_item, dict) else None
                if isinstance(value, str) and re.fullmatch(r"CWE-\d+", value) and value not in cwes:
                    cwes.append(value)
    references = []
    for reference in cve.get("references", []) if isinstance(cve.get("references"), list) else []:
        url = reference.get("url") if isinstance(reference, dict) else None
        if isinstance(url, str) and url not in references:
            references.append(url)
    return {
        "cve_id": cve_id,
        "score": score,
        "cvss_version": cvss_version,
        "cvss_source": cvss_source,
        "cvss_vector": cvss_vector,
        "cvss_vectors": cvss_vectors,
        "description": description,
        "published": cve.get("published"),
        "last_modified": cve.get("lastModified"),
        "cwe_ids": cwes,
        "affected_cpe_matches": _nvd_cpe_matches(cve.get("configurations", [])),
        "configuration_tree": cve.get("configurations", []),
        "configuration_status": "available" if isinstance(cve.get("configurations"), list) and cve.get("configurations") else "unavailable",
        "source_identifier": cve.get("sourceIdentifier"),
        "vuln_status": cve.get("vulnStatus"),
        "references": references,
        "Link": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
        "applicability": "unknown",
        "source": NVD_API_SOURCE,
        "source_record": item,
    }


_CPE_ATTRIBUTE_NAMES = (
    "part", "vendor", "product", "version", "update", "edition",
    "language", "sw_edition", "target_sw", "target_hw", "other",
)


def _parse_cpe_23(value):
    """Parse a validated CPE 2.3 formatted string without losing escaped values."""
    if not _is_valid_cpe_23(value):
        return None
    body = value[8:]
    fields, current = [], []
    index = 0
    while index < len(body):
        char = body[index]
        if char == "\\":
            current.extend((char, body[index + 1]))
            index += 2
        elif char == ":":
            fields.append("".join(current))
            current = []
            index += 1
        else:
            current.append(char)
            index += 1
    fields.append("".join(current))

    def decode(attribute):
        output = []
        index = 0
        while index < len(attribute):
            if attribute[index] == "\\":
                output.append(attribute[index + 1])
                index += 2
            else:
                output.append(attribute[index])
                index += 1
        return "".join(output)

    return {
        "formatted_string": value,
        "raw_attributes": dict(zip(_CPE_ATTRIBUTE_NAMES, fields)),
        "attributes": {name: decode(raw).casefold() for name, raw in zip(_CPE_ATTRIBUTE_NAMES, fields)},
        "attribute_states": {
            name: "ANY" if raw == "*" else "NA" if raw == "-" else "VALUE"
            for name, raw in zip(_CPE_ATTRIBUTE_NAMES, fields)
        },
    }


_NUMERIC_DOTTED_VERSION = re.compile(r"^\d+(?:\.\d+)*$")


def _compare_supported_versions(left, right):
    """Compare dotted numeric versions only; return None for unsupported formats."""
    if not isinstance(left, str) or not isinstance(right, str):
        return None
    left, right = left.strip(), right.strip()
    if not _NUMERIC_DOTTED_VERSION.fullmatch(left) or not _NUMERIC_DOTTED_VERSION.fullmatch(right):
        return None
    left_parts, right_parts = left.split("."), right.split(".")
    if (
        len(left) > 256 or len(right) > 256
        or any(len(part) > 9 for part in left_parts + right_parts)
    ):
        return None
    left_parts = [int(part) for part in left_parts]
    right_parts = [int(part) for part in right_parts]
    size = max(len(left_parts), len(right_parts))
    left_parts.extend([0] * (size - len(left_parts)))
    right_parts.extend([0] * (size - len(right_parts)))
    return (left_parts > right_parts) - (left_parts < right_parts)


def _decode_cpe_attribute(value):
    output = []
    index = 0
    while index < len(value):
        if value[index] == "\\":
            output.append(value[index + 1])
            index += 2
        else:
            output.append(value[index])
            index += 1
    return "".join(output)


def _has_unescaped_cpe_wildcard(value):
    index = 0
    while index < len(value):
        if value[index] == "\\":
            index += 2
        elif value[index] in "*?":
            return True
        else:
            index += 1
    return False


def _criterion_attribute_match(criterion, target):
    """Return True/False/None for a CPE attribute (None means evidence missing)."""
    if not isinstance(criterion, str):
        return None
    if target is None or target == "":
        return True if criterion == "*" else None
    if criterion == "*":
        return True
    if not isinstance(target, str):
        return None
    if criterion == "-" or target == "-":
        return criterion == target
    if target == "*" or _has_unescaped_cpe_wildcard(target):
        return None

    pattern = []
    index = 0
    while index < len(criterion):
        char = criterion[index]
        if char == "\\":
            pattern.append(("literal", criterion[index + 1].casefold()))
            index += 2
        elif char in "*?":
            pattern.append((char, None))
            index += 1
        else:
            pattern.append(("literal", char.casefold()))
            index += 1

    value = _decode_cpe_attribute(target).casefold()
    value_index = 0
    pattern_index = 0
    last_star = -1
    star_value_index = -1
    while value_index < len(value):
        if pattern_index < len(pattern) and (
            pattern[pattern_index][0] == "?"
            or (
                pattern[pattern_index][0] == "literal"
                and pattern[pattern_index][1] == value[value_index]
            )
        ):
            pattern_index += 1
            value_index += 1
        elif pattern_index < len(pattern) and pattern[pattern_index][0] == "*":
            last_star = pattern_index
            star_value_index = value_index
            pattern_index += 1
        elif last_star >= 0:
            star_value_index += 1
            value_index = star_value_index
            pattern_index = last_star + 1
        else:
            return False
    while pattern_index < len(pattern) and pattern[pattern_index][0] == "*":
        pattern_index += 1
    return pattern_index == len(pattern)


def _evaluate_cpe_match(match, target):
    """Evaluate one NVD CPE match criterion against one evidence-backed target CPE."""
    if not isinstance(match, dict):
        return {"result": "unknown", "reason": "Malformed NVD CPE match criterion."}
    criterion_text = match.get("criteria")
    criterion = _parse_cpe_23(criterion_text)
    if criterion is None or not isinstance(target, dict) or not isinstance(target.get("cpe"), str):
        return {"result": "unknown", "reason": "CPE criteria or evidence-backed target CPE is unavailable."}
    observed = _parse_cpe_23(target["cpe"])
    if observed is None:
        return {"result": "unknown", "reason": "Target CPE evidence is malformed."}

    bounds = {name: match.get(name) for name in (
        "versionStartIncluding", "versionStartExcluding", "versionEndIncluding", "versionEndExcluding"
    )}
    checks = {}
    for name in _CPE_ATTRIBUTE_NAMES:
        criterion_value = criterion["raw_attributes"][name]
        if name == "version" and any(bounds.values()):
            criterion_value = "*"
        checks[name] = _criterion_attribute_match(criterion_value, observed["raw_attributes"][name])

    failed = [name for name, value in checks.items() if value is False]
    unresolved = [name for name, value in checks.items() if value is None]
    version = observed["raw_attributes"]["version"]
    version_result = "match"
    unsupported = False
    start_inc = bounds["versionStartIncluding"]
    start_exc = bounds["versionStartExcluding"]
    end_inc = bounds["versionEndIncluding"]
    end_exc = bounds["versionEndExcluding"]
    if (start_inc and start_exc) or (end_inc and end_exc):
        unresolved.append("contradictory_version_bounds")
    elif any(bounds.values()):
        if version in {"*", "-", ""}:
            unresolved.append("target_version")
        else:
            for boundary, inclusive, relation in (
                (start_inc, True, "lower"), (start_exc, False, "lower"),
                (end_inc, True, "upper"), (end_exc, False, "upper"),
            ):
                if boundary is None:
                    continue
                comparison = _compare_supported_versions(version, boundary)
                if comparison is None:
                    unsupported = True
                    continue
                if relation == "lower" and (comparison < 0 or (comparison == 0 and not inclusive)):
                    version_result = "no_match"
                if relation == "upper" and (comparison > 0 or (comparison == 0 and not inclusive)):
                    version_result = "no_match"
    else:
        criterion_version = criterion["raw_attributes"]["version"]
        if criterion_version == "*":
            version_result = "match"
        elif version in {"*", "-", ""}:
            unresolved.append("target_version")
        else:
            exact = _criterion_attribute_match(criterion_version, version)
            if exact is False:
                comparison = _compare_supported_versions(
                    _decode_cpe_attribute(version),
                    _decode_cpe_attribute(criterion_version),
                )
                if comparison is None:
                    unsupported = True
                else:
                    version_result = "no_match"

    if failed or version_result == "no_match":
        result = "false"
    elif unsupported:
        result = "unsupported_version_comparison"
    elif unresolved:
        result = "unknown"
    else:
        result = "true"
    return {
        "result": result,
        "criteria": criterion_text,
        "matchCriteriaId": match.get("matchCriteriaId"),
        "vulnerable": match.get("vulnerable"),
        "version_bounds": bounds,
        "target_cpe": target["cpe"],
        "attribute_checks": checks,
        "unresolved_conditions": unresolved,
        "reason": "CPE attributes and version condition evaluated." if result in {"true", "false"} else "One or more CPE or version conditions could not be established.",
    }


def _tri_state(operator, values):
    """Combine true/false/unknown/unsupported states without hiding unsupported checks."""
    if not values:
        return "unknown"
    operator = str(operator or "").upper()
    if operator == "AND":
        if "false" in values:
            return "false"
        if all(value == "true" for value in values):
            return "true"
        if "unsupported_version_comparison" in values:
            return "unsupported_version_comparison"
        return "unknown"
    if operator == "OR":
        if "true" in values:
            return "true"
        if all(value == "false" for value in values):
            return "false"
        if "unsupported_version_comparison" in values:
            return "unsupported_version_comparison"
        return "unknown"
    return "unknown"


def _expression_supports_vulnerable_match(operator, components, result):
    if result != "true":
        return False
    operator = str(operator or "").upper()
    if operator == "AND":
        return all(item.get("result") == "true" for item in components) and any(
            item.get("positive_vulnerable_match") for item in components
        )
    if operator == "OR":
        return any(
            item.get("result") == "true" and item.get("positive_vulnerable_match")
            for item in components
        )
    return False


def evaluate_nvd_configurations(configurations, target_cpes):
    """Evaluate NVD's recursive AND/OR/negate tree using explicit three-valued states."""
    if not isinstance(configurations, list) or not configurations:
        return {
            "result": "configuration_unresolved",
            "positive_vulnerable_match": False,
            "configurations": [],
            "reason": "NVD supplied no configuration tree.",
        }
    target_cpes = target_cpes if isinstance(target_cpes, list) else []
    evaluations = []

    def node_evaluation(node, negated_ancestor=False):
        if not isinstance(node, dict):
            return {"result": "unknown", "positive_vulnerable_match": False, "reason": "Malformed NVD configuration node."}
        components = []
        matches = node.get("cpeMatch", [])
        if isinstance(matches, list):
            for match in matches:
                candidate_results = [_evaluate_cpe_match(match, target) for target in target_cpes]
                state = _tri_state("OR", [item["result"] for item in candidate_results]) if candidate_results else "unknown"
                vulnerable_match = (
                    match.get("vulnerable") is True
                    and state == "true"
                    and not negated_ancestor
                    if isinstance(match, dict)
                    else False
                )
                components.append({
                    "kind": "cpeMatch",
                    "result": state,
                    "evaluations": candidate_results,
                    "vulnerable": match.get("vulnerable") if isinstance(match, dict) else None,
                    "positive_vulnerable_match": vulnerable_match,
                })
        children = node.get("nodes", [])
        if isinstance(children, list):
            for child in children:
                components.append({
                    "kind": "node",
                    **node_evaluation(child, negated_ancestor or node.get("negate") is True),
                })
        operator = node.get("operator")
        result = _tri_state(operator, [item["result"] for item in components])
        negate = node.get("negate") is True
        if negate:
            result = {"true": "false", "false": "true"}.get(result, result)
        support = (
            not negate
            and _expression_supports_vulnerable_match(operator, components, result)
        )
        return {
            "result": result,
            "operator": operator,
            "negate": negate,
            "components": components,
            "positive_vulnerable_match": support,
        }

    for configuration in configurations:
        if not isinstance(configuration, dict) or not isinstance(configuration.get("nodes"), list):
            evaluations.append({
                "result": "unknown",
                "positive_vulnerable_match": False,
                "reason": "Malformed or unresolved NVD configuration.",
            })
            continue
        root_nodes = [node_evaluation(node, configuration.get("negate") is True) for node in configuration["nodes"]]
        operator = configuration.get("operator", "OR")
        result = _tri_state(operator, [node["result"] for node in root_nodes])
        negate = configuration.get("negate") is True
        if negate:
            result = {"true": "false", "false": "true"}.get(result, result)
        support = (
            not negate
            and _expression_supports_vulnerable_match(operator, root_nodes, result)
        )
        evaluations.append({
            "result": result,
            "operator": operator,
            "negate": negate,
            "nodes": root_nodes,
            "positive_vulnerable_match": support,
        })

    result = _tri_state("OR", [item["result"] for item in evaluations])
    support = result == "true" and any(
        item["result"] == "true" and item.get("positive_vulnerable_match")
        for item in evaluations
    )
    return {
        "result": result,
        "positive_vulnerable_match": support,
        "configurations": evaluations,
        "reason": "NVD configuration tree evaluated with unknown-preserving logic.",
    }


def _independent_evidence_count(evidence, expected_value=None):
    if not isinstance(evidence, list):
        return 0
    source_ids = set()
    for item in evidence:
        if not isinstance(item, dict):
            continue
        source = item.get("source_id") or item.get("source")
        value = item.get("value")
        if not isinstance(source, str) or not source.strip():
            continue
        if expected_value is not None and (
            not isinstance(value, str)
            or value.strip().casefold() != str(expected_value).strip().casefold()
        ):
            continue
        source_ids.add(source.strip().casefold())
    return len(source_ids)


def _cpe_has_independent_provenance(target):
    if not isinstance(target, dict) or not _is_valid_cpe_23(target.get("cpe")):
        return False
    evidence = target.get("evidence", [])
    if isinstance(evidence, list):
        sources = [
            {"source": item.get("source_id") or item.get("source"), "value": target["cpe"]}
            for item in evidence
            if isinstance(item, dict)
        ]
    else:
        sources = []
    return _independent_evidence_count(sources, target["cpe"]) >= 2


def evaluate_cve_applicability(record, target_attribution):
    """Return explainable applicability; require corroborated evidence to confirm."""
    target_attribution = target_attribution if isinstance(target_attribution, dict) else {}
    candidate_cpes = target_attribution.get("target_cpes")
    if not isinstance(candidate_cpes, list):
        candidate_cpes = target_attribution.get("confirmed_target_cpes", [])
    if not isinstance(candidate_cpes, list):
        candidate_cpes = []
    tree = record.get("configuration_tree") if isinstance(record, dict) else None
    evaluation = evaluate_nvd_configurations(tree, candidate_cpes)
    conflict = bool(target_attribution.get("conflict"))
    hidden = bool(target_attribution.get("origin_hidden"))
    product_evidence = target_attribution.get("product_evidence", [])
    version_evidence = target_attribution.get("version_evidence", [])
    candidate_product = target_attribution.get("candidate_product")
    candidate_version = target_attribution.get("candidate_version")
    product_confirmed = (
        isinstance(candidate_product, str)
        and bool(candidate_product.strip())
        and bool(target_attribution.get("product_confirmed"))
        and _independent_evidence_count(product_evidence, candidate_product) >= 2
    )
    version_confirmed = (
        isinstance(candidate_version, str)
        and bool(candidate_version.strip())
        and bool(target_attribution.get("version_confirmed"))
        and _independent_evidence_count(version_evidence, candidate_version) >= 2
    )
    cpe_confirmed = any(_cpe_has_independent_provenance(item) for item in candidate_cpes)
    sufficient_evidence = product_confirmed and version_confirmed and cpe_confirmed

    if hidden or conflict:
        status = "INSUFFICIENT_EVIDENCE"
        reason = "Origin is hidden or technology evidence conflicts; applicability was not attributed."
    elif evaluation["result"] == "unsupported_version_comparison":
        status = "UNSUPPORTED_VERSION_COMPARISON"
        reason = "A CPE version or NVD boundary uses a format outside the supported dotted-numeric comparator."
    elif evaluation["result"] == "configuration_unresolved":
        status = "NOT_EVALUATED"
        reason = "NVD provided no configuration statement to evaluate."
    elif evaluation["result"] == "false" and sufficient_evidence:
        status = "NOT_APPLICABLE"
        reason = "Corroborated target product/version/CPE evidence does not satisfy the NVD configuration."
    elif (
        evaluation["result"] == "true"
        and evaluation.get("positive_vulnerable_match")
        and sufficient_evidence
    ):
        status = "CONFIRMED_APPLICABLE"
        reason = "Corroborated target product/version/CPE evidence satisfies a positive vulnerable branch of the NVD configuration tree."
    elif evaluation["result"] in {"true", "unknown"} and (
        candidate_product or candidate_version or candidate_cpes
    ):
        status = "POTENTIALLY_APPLICABLE"
        reason = "A target product/version or CPE candidate exists, but corroboration or a configuration condition remains unverified."
    elif evaluation["result"] == "unknown":
        status = "UNKNOWN"
        reason = "Target evidence is missing or the NVD configuration could not be fully evaluated."
    elif evaluation["result"] == "false":
        status = "INSUFFICIENT_EVIDENCE"
        reason = "A negative applicability result requires corroborated target product/version/CPE evidence."
    else:
        status = "CONFIGURATION_UNRESOLVED"
        reason = "NVD configuration data is malformed or incomplete."

    return {
        "cve_id": record.get("cve_id") if isinstance(record, dict) else None,
        "source": record.get("source", NVD_API_SOURCE) if isinstance(record, dict) else NVD_API_SOURCE,
        "retrieved_at_utc": record.get("retrieved_at_utc") if isinstance(record, dict) else None,
        "target_product": candidate_product,
        "target_version": candidate_version,
        "product_evidence": product_evidence,
        "version_evidence": version_evidence,
        "candidate_target_cpes": candidate_cpes,
        "confirmed_target_cpes": [item for item in candidate_cpes if _cpe_has_independent_provenance(item)],
        "configuration_result": evaluation.get("result"),
        "positive_vulnerable_match": evaluation.get("positive_vulnerable_match", False),
        "configuration_evaluation": evaluation,
        "status": status,
        "reason": reason,
        "unresolved_conditions": (
            [evaluation.get("reason", "NVD configuration remains unresolved.")]
            if evaluation.get("result") in {"unknown", "configuration_unresolved", "unsupported_version_comparison"}
            else []
        ),
    }


def fetch_nvd_data_structured(search_query, is_cpe=False, max_pages=None, page_size=None):
    """Fetch NVD data while preserving transport, response, and completeness status."""
    query = str(search_query or "").strip()
    if _CVE_ID_PATTERN.fullmatch(query):
        params = {"cveId": query.upper()}
    elif is_cpe and _is_valid_cpe_23(query):
        params = {"cpeName": query}
    else:
        # Technology labels such as "apache" are keywords, never CPE identifiers.
        params = {"keywordSearch": query}

    api_key = os.environ.get("NVD_API_KEY", "").strip()
    headers = {"apiKey": api_key} if api_key else {}
    requested_page_size = NVD_PAGE_SIZE if page_size is None else max(1, min(int(page_size), NVD_PAGE_SIZE))
    records, seen_ids = [], set()
    total_results = None
    malformed_records = 0
    received_count = 0
    pages = []
    start_index = 0
    while True:
        page_params = {**params, "startIndex": start_index, "resultsPerPage": requested_page_size}
        if start_index and pages:
            # NVD's published unauthenticated limit is five requests per 30 seconds;
            # keyed callers are paced below the documented 50 requests per 30 seconds.
            time.sleep(0.61 if api_key else 6.1)
        try:
            response = requests.get(
                NVD_CVE_API_URL,
                params=page_params,
                headers=headers,
                timeout=20,
                verify=True,
                allow_redirects=False,
            )
        except requests.Timeout:
            status, error = "timeout", "NVD request timed out."
            break
        except requests.exceptions.SSLError:
            status, error = "tls_error", "NVD TLS certificate verification failed; verified HTTPS remains enabled."
            break
        except requests.RequestException as exc:
            status, error = "network_error", type(exc).__name__
            break
        status_code = getattr(response, "status_code", None)
        pages.append({"start_index": start_index, "http_status": status_code})
        if status_code == 429:
            status, error = "rate_limited", "NVD returned HTTP 429."
            break
        if not isinstance(status_code, int) or not 200 <= status_code < 300:
            status, error = "http_error", f"NVD returned HTTP {status_code}."
            break
        try:
            data = response.json()
        except (ValueError, TypeError):
            status, error = "malformed", "NVD response was not valid JSON."
            break
        if not isinstance(data, dict) or not isinstance(data.get("vulnerabilities"), list):
            status, error = "malformed", "NVD response is missing a valid vulnerabilities list."
            break
        received = data["vulnerabilities"]
        received_count += len(received)
        for item in received:
            if not isinstance(item, dict) or not isinstance(item.get("cve"), dict):
                malformed_records += 1
                continue
            cve_id = item["cve"].get("id")
            if not isinstance(cve_id, str) or not _CVE_ID_PATTERN.fullmatch(cve_id):
                malformed_records += 1
                continue
            normalized_id = cve_id.upper()
            if normalized_id in seen_ids:
                continue
            seen_ids.add(normalized_id)
            records.append(_normalize_nvd_record(item))
        page_total = data.get("totalResults")
        if isinstance(page_total, bool) or not isinstance(page_total, int) or page_total < 0:
            status, error = "malformed", "NVD response is missing a valid totalResults value."
            break
        if total_results is None:
            total_results = page_total
        elif page_total != total_results:
            status, error = "partial", "NVD totalResults changed during paginated retrieval."
            break
        response_start_index = data.get("startIndex")
        if response_start_index is not None and response_start_index != start_index:
            status, error = "malformed", "NVD page startIndex did not match the requested offset."
            break
        response_page_size = data.get("resultsPerPage")
        if response_page_size is not None and (isinstance(response_page_size, bool) or not isinstance(response_page_size, int) or response_page_size < len(received)):
            status, error = "malformed", "NVD resultsPerPage metadata was inconsistent with the page."
            break
        if len(received) > requested_page_size or (received and start_index + len(received) > total_results):
            status, error = "malformed", "NVD page metadata is inconsistent with its records."
            break
        pages[-1].update({"response_start_index": response_start_index, "results_per_page": response_page_size, "total_results": page_total, "received_count": len(received)})
        start_index += len(received)
        if start_index >= total_results:
            status = "partial" if malformed_records or len(records) != total_results else ("success" if records else "empty")
            error = f"Ignored {malformed_records} malformed NVD record(s)." if malformed_records else None
            if len(records) != total_results and not malformed_records:
                error = "NVD returned duplicate or missing CVE IDs across pages."
            break
        if max_pages is not None and len(pages) >= max(1, int(max_pages)):
            status, error = "partial", "NVD retrieval stopped at the explicitly requested page limit."
            break
        if not received:
            status, error = "partial", "NVD returned an empty page before all results were received."
            break
    complete = status in {"success", "empty"} and received_count == total_results
    return _nvd_result(
        status, records=records, total_results=total_results,
        received_count=received_count, error=error, complete=complete,
        pages=pages, pagination_complete=complete,
        query_type=next(iter(params)),
        api_key_configured=bool(api_key),
    )


def fetch_nvd_data(search_query, is_cpe=False):
    """Legacy list-returning wrapper; failures still collapse to [], so prefer the structured API."""
    result = fetch_nvd_data_structured(search_query, is_cpe=is_cpe)
    if result["status"] in {"success", "empty", "partial"}:
        return result["records"]
    return []


# ==========================================================
# MULTI-LAYER BANNER GRABBING ENGINE
# ==========================================================

REQUEST_TIMEOUT = 7
SOCKET_TIMEOUT = 5
MAX_REDIRECTS = 8

ADVANCED_HEADERS = [
    "Server",
    "X-Powered-By",
    "Via",
    "Alt-Svc",
    "CF-Ray",
    "CF-Cache-Status",
    "X-Cache",
    "X-Served-By",
    "X-Generator",
    "X-Backend",
    "X-Runtime",
    "NEL",
    "Report-To",
    "X-Amz",
    "X-Drupal",
    "X-Varnish"
]

TECHNOLOGY_SIGNATURES = [
    {
        "name": "Apache",
        "type": "Web Server",
        "patterns": ["apache", "apache httpd"],
        "version_regex": [
            r"apache(?:/?|\s+httpd/?)([0-9][0-9a-zA-Z._-]*)"
        ]
    },
    {
        "name": "Nginx",
        "type": "Web Server",
        "patterns": ["nginx"],
        "version_regex": [
            r"nginx/?([0-9][0-9a-zA-Z._-]*)"
        ]
    },
    {
        "name": "LiteSpeed",
        "type": "Web Server",
        "patterns": ["litespeed", "lsws"],
        "version_regex": [
            r"litespeed/?([0-9][0-9a-zA-Z._-]*)"
        ]
    },
    {
        "name": "OpenResty",
        "type": "Web Server",
        "patterns": ["openresty"],
        "version_regex": [
            r"openresty/?([0-9][0-9a-zA-Z._-]*)"
        ]
    },
    {
        "name": "Caddy",
        "type": "Web Server",
        "patterns": ["caddy"],
        "version_regex": [
            r"caddy/?([0-9][0-9a-zA-Z._-]*)"
        ]
    },
    {
        "name": "Tomcat",
        "type": "Application Server",
        "patterns": ["tomcat", "apache-coyote"],
        "version_regex": [
            r"tomcat/?([0-9][0-9a-zA-Z._-]*)",
            r"apache-coyote/?([0-9][0-9a-zA-Z._-]*)"
        ]
    },
    {
        "name": "Jetty",
        "type": "Application Server",
        "patterns": ["jetty"],
        "version_regex": [
            r"jetty/?([0-9][0-9a-zA-Z._-]*)"
        ]
    },
    {
        "name": "Gunicorn",
        "type": "Application Server",
        "patterns": ["gunicorn"],
        "version_regex": [
            r"gunicorn/?([0-9][0-9a-zA-Z._-]*)"
        ]
    },
    {
        "name": "uWSGI",
        "type": "Application Server",
        "patterns": ["uwsgi", "uWSGI"],
        "version_regex": [
            r"uwsgi/?([0-9][0-9a-zA-Z._-]*)"
        ]
    },
    {
        "name": "Express",
        "type": "Framework",
        "patterns": ["express"],
        "version_regex": [
            r"express/?([0-9][0-9a-zA-Z._-]*)"
        ]
    },
    {
        "name": "NodeJS",
        "type": "Runtime",
        "patterns": ["nodejs", "node.js", "node"],
        "version_regex": [
            r"node(?:js|\.js)?/?([0-9][0-9a-zA-Z._-]*)"
        ]
    },
    {
        "name": "PHP",
        "type": "Runtime",
        "patterns": ["php"],
        "version_regex": [
            r"php/?([0-9][0-9a-zA-Z._-]*)",
            r"x-powered-by:\s*php/?([0-9][0-9a-zA-Z._-]*)"
        ]
    },
    {
        "name": "Laravel",
        "type": "Framework",
        "patterns": ["laravel", "laravel_session"],
        "version_regex": [
            r"laravel/?([0-9][0-9a-zA-Z._-]*)"
        ]
    },
    {
        "name": "ASP.NET",
        "type": "Framework",
        "patterns": ["asp.net", "x-aspnet-version", "x-aspnetmvc-version"],
        "version_regex": [
            r"asp\.net/?([0-9][0-9a-zA-Z._-]*)",
            r"x-aspnet-version:\s*([0-9][0-9a-zA-Z._-]*)",
            r"x-aspnetmvc-version:\s*([0-9][0-9a-zA-Z._-]*)"
        ]
    },
    {
        "name": "IIS",
        "type": "Web Server",
        "patterns": ["iis", "microsoft-iis"],
        "version_regex": [
            r"microsoft-iis/?([0-9][0-9a-zA-Z._-]*)",
            r"iis/?([0-9][0-9a-zA-Z._-]*)"
        ]
    }
]

WAF_SIGNATURES = {
    "Cloudflare": [
        "cf-ray",
        "cf-cache-status",
        "cloudflare",
        "__cf_bm",
        "cf-chl"
    ],
    "Imperva": [
        "imperva",
        "incapsula",
        "x-iinfo",
        "visid_incap",
        "incap_ses"
    ],
    "Sucuri": [
        "sucuri",
        "x-sucuri-id",
        "x-sucuri-cache"
    ],
    "AWS WAF": [
        "aws-waf",
        "awselb",
        "awsalb",
        "x-amzn-waf",
        "x-amz-cf",
        "x-amzn-requestid"
    ],
    "Azure Front Door": [
        "azurefrontdoor",
        "azure front door",
        "x-azure-ref",
        "afd",
        "azurefd"
    ],
    "Fastly": [
        "fastly",
        "x-served-by",
        "x-cache-hits"
    ],
    "StackPath": [
        "stackpath",
        "x-sp",
        "sprequestguid"
    ],
    "Akamai": [
        "akamai",
        "akamai-ghost",
        "ak_bmsc",
        "x-akamai"
    ],
    "Barracuda": [
        "barracuda",
        "barra_counter_session"
    ],
    "F5 BIG-IP": [
        "bigip",
        "big-ip",
        "f5",
        "bigipserver",
        "x-wa-info"
    ],
    "Fortinet": [
        "fortinet",
        "fortiweb",
        "fortigate"
    ],
    "Google Cloud Armor": [
        "google cloud armor",
        "cloud armor",
        "x-goog",
        "gclb"
    ]
}

CDN_SIGNATURES = {
    "Cloudflare": [
        "cf-ray",
        "cf-cache-status",
        "cloudflare"
    ],
    "Akamai": [
        "akamai",
        "x-akamai",
        "akamai-ghost"
    ],
    "Fastly": [
        "fastly",
        "x-served-by"
    ],
    "AWS CloudFront": [
        "cloudfront",
        "x-amz-cf",
        "x-cache: hit from cloudfront",
        "x-cache: miss from cloudfront"
    ],
    "Azure Front Door": [
        "azurefrontdoor",
        "x-azure-ref",
        "azurefd"
    ],
    "StackPath": [
        "stackpath",
        "x-sp"
    ],
    "Sucuri": [
        "sucuri"
    ],
    "Google CDN": [
        "x-goog",
        "google frontend",
        "gfe"
    ]
}


ADAPTIVE_TECHNOLOGY_SIGNATURES = {
    "Apache": [
        {
            "id": "server_header",
            "label": "Server Header",
            "sources": ["server_header"],
            "patterns": [r"\bapache\b", r"\bapache httpd\b"]
        },
        {
            "id": "apache_default_error_page",
            "label": "Apache Default Error Page",
            "sources": ["html_text"],
            "patterns": [
                r"apache(?:/\d[\w.\-]*)? server at",
                r"<address>apache"
            ]
        },
        {
            "id": "apache_etag",
            "label": "Apache Style ETag",
            "sources": ["response_headers"],
            "patterns": [r"etag:\s*\"[0-9a-f]+-[0-9a-f]+-[0-9a-f]+\""]
        },
        {
            "id": "apache_response_header",
            "label": "Apache Response Header Pattern",
            "sources": ["raw_socket_banner"],
            "patterns": [r"server:\s*apache(?:/|\s|$)"]
        },
        {
            "id": "apache_html_signature",
            "label": "Apache HTML Signature",
            "sources": ["html_text", "html_comments"],
            "patterns": [r"apache", r"mod_ssl", r"apache server"]
        },
        {
            "id": "apache_redirect_or_status",
            "label": "Apache Redirect or Status Evidence",
            "sources": ["redirect_chain"],
            "patterns": [r"server=.*apache"]
        }
    ],
    "Nginx": [
        {
            "id": "server_header",
            "label": "Server Header",
            "sources": ["server_header"],
            "patterns": [r"\bnginx\b"]
        },
        {
            "id": "nginx_default_error_page",
            "label": "Nginx Default Error Page",
            "sources": ["html_text"],
            "patterns": [r"<center>nginx</center>", r"nginx/\d"]
        },
        {
            "id": "nginx_response_header",
            "label": "Nginx Response Header Pattern",
            "sources": ["raw_socket_banner"],
            "patterns": [r"server:\s*nginx(?:/|\s|$)"]
        },
        {
            "id": "nginx_page_title",
            "label": "Page Title",
            "sources": ["page_title"],
            "patterns": [r"welcome to nginx", r"nginx"]
        },
        {
            "id": "nginx_redirect_or_status",
            "label": "Nginx Redirect or Status Evidence",
            "sources": ["redirect_chain"],
            "patterns": [r"server=.*nginx"]
        }
    ],
    "LiteSpeed": [
        {
            "id": "server_header",
            "label": "Server Header",
            "sources": ["server_header"],
            "patterns": [r"\blitespeed\b", r"\blsws\b"]
        },
        {
            "id": "litespeed_cookie",
            "label": "Cookie",
            "sources": ["set_cookie"],
            "patterns": [r"litespeed", r"\bls[a-z_]*sess"]
        },
        {
            "id": "litespeed_response_header",
            "label": "LiteSpeed Response Header Pattern",
            "sources": ["raw_socket_banner"],
            "patterns": [r"server:\s*litespeed", r"server:\s*openlitespeed"]
        },
        {
            "id": "litespeed_html_signature",
            "label": "LiteSpeed HTML Signature",
            "sources": ["html_text", "html_comments"],
            "patterns": [r"litespeed", r"openlitespeed"]
        }
    ],
    "PHP": [
        {
            "id": "x_powered_by",
            "label": "X-Powered-By",
            "sources": ["x_powered_by"],
            "patterns": [r"\bphp\b"]
        },
        {
            "id": "phpsessid_cookie",
            "label": "Cookie",
            "sources": ["set_cookie"],
            "patterns": [r"\bphpsessid\b"]
        },
        {
            "id": "php_error_signature",
            "label": "PHP Error Signature",
            "sources": ["html_text", "html_comments"],
            "patterns": [
                r"fatal error:",
                r"warning:\s+.*\bon line\b",
                r"notice:\s+.*\bon line\b",
                r"<b>warning</b>:"
            ]
        },
        {
            "id": "php_response_header",
            "label": "PHP Response Header",
            "sources": ["raw_socket_banner"],
            "patterns": [r"x-powered-by:\s*php"]
        }
    ],
    "WordPress": [
        {
            "id": "wp_content",
            "label": "wp-content",
            "sources": ["html_text", "response_headers", "redirect_chain"],
            "patterns": [r"wp-content", r"wp-includes"]
        },
        {
            "id": "wp_json",
            "label": "wp-json",
            "sources": ["html_text", "response_headers", "redirect_chain"],
            "patterns": [r"wp-json", r"rest_route="]
        },
        {
            "id": "meta_generator",
            "label": "Meta Generator",
            "sources": ["meta_generator"],
            "patterns": [r"wordpress"]
        },
        {
            "id": "wordpress_rest_api",
            "label": "WordPress REST API",
            "sources": ["html_text", "response_headers"],
            "patterns": [r"https?://[^\"']+/wp-json/?", r"<link[^>]+wp-json"]
        },
        {
            "id": "xml_rpc",
            "label": "XML-RPC Endpoint",
            "sources": ["html_text", "response_headers"],
            "patterns": [r"xmlrpc\.php"]
        }
    ],
    "ASP.NET": [
        {
            "id": "x_powered_by",
            "label": "X-Powered-By",
            "sources": ["x_powered_by"],
            "patterns": [r"asp\.net"]
        },
        {
            "id": "aspnet_headers",
            "label": "ASP.NET Response Header",
            "sources": ["response_headers"],
            "patterns": [r"x-aspnet-version:", r"x-aspnetmvc-version:"]
        },
        {
            "id": "aspnet_cookie",
            "label": "Cookie",
            "sources": ["set_cookie"],
            "patterns": [r"asp\.net_sessionid"]
        },
        {
            "id": "aspnet_html_signature",
            "label": "ASP.NET HTML Signature",
            "sources": ["html_text"],
            "patterns": [r"__viewstate", r"__eventvalidation"]
        }
    ]
}


def _append_unique(items, value):

    if value and value not in items:
        items.append(value)


def _lower(value):

    return str(value or "").lower()


def _safe_header_get(headers, name, default="-"):

    target = name.lower()

    for key, value in headers.items():

        if key.lower() == target:
            return value

    return default


def _build_header_text(headers):

    return "\n".join(
        f"{key}: {value}"
        for key, value in headers.items()
    )


def _merge_headers(destination, source):

    for key, value in source.items():

        value = str(value)

        existing_key = None

        for current_key in destination.keys():

            if current_key.lower() == key.lower():
                existing_key = current_key
                break

        if existing_key:

            if value not in destination[existing_key]:
                destination[existing_key] = (
                    f"{destination[existing_key]} | {value}"
                )

        else:

            destination[key] = value


def _normalize_host_port(host_value, default_port=80):

    host_value = str(host_value or "").strip()

    if not host_value:
        return "", default_port

    if "://" in host_value:
        parsed = urlparse(host_value)
    else:
        parsed = urlparse(f"//{host_value}")

    host = parsed.hostname or host_value.split("/")[0]

    try:
        port = parsed.port or default_port
    except ValueError:
        port = default_port

    return host, port


def normalize_url(target):

    target = str(target or "").strip()

    if not target:
        return ""

    if not target.startswith(("http://", "https://")):
        return "https://" + target

    return target


def _parse_target(target):

    normalized = normalize_url(target)

    parsed = urlparse(normalized)

    if not parsed.hostname and parsed.path:
        normalized = "https://" + parsed.path
        parsed = urlparse(normalized)

    host = parsed.hostname or ""

    try:
        port = parsed.port
    except ValueError:
        port = None

    path = parsed.path or "/"

    if parsed.query:
        path = f"{path}?{parsed.query}"

    return {
        "normalized": normalized,
        "parsed": parsed,
        "host": host,
        "port": port,
        "path": path
    }


def _format_netloc(host, port=None):

    if ":" in host and not host.startswith("["):
        host = f"[{host}]"

    if port:
        return f"{host}:{port}"

    return host


def _build_url(parts, scheme):

    parsed = parts["parsed"]
    host = parts["host"]

    if not host:
        return ""

    port = parts["port"]

    if (
        (scheme == "https" and port == 443)
        or (scheme == "http" and port == 80)
    ):
        port = None

    netloc = _format_netloc(host, port)

    path = parsed.path or "/"

    query = f"?{parsed.query}" if parsed.query else ""

    return f"{scheme}://{netloc}{path}{query}"


def _request_layer(
    session,
    method,
    url,
    allow_redirects,
    local_validation_mode=False,
):

    headers = {
        "User-Agent": (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
            "AppleWebKit/537.36 (KHTML, like Gecko) "
            "Chrome/124.0 Safari/537.36"
        ),
        "Accept": (
            "text/html,application/xhtml+xml,application/xml;q=0.9,"
            "*/*;q=0.8"
        ),
        "Accept-Language": "en-US,en;q=0.8",
        "Connection": "close"
    }

    start = time.perf_counter()

    response = scoped_request(
        method,
        url,
        session=session,
        timeout=REQUEST_TIMEOUT,
        verify=True,
        allow_redirects=allow_redirects,
        headers=headers,
        local_validation=local_validation_mode,
    )

    elapsed_ms = round(
        (time.perf_counter() - start) * 1000,
        2
    )

    return response, elapsed_ms


def _extract_redirect_chain(response):

    chain = []

    for hop in list(response.history) + [response]:

        chain.append({
            "url": hop.url,
            "requested_url": hop.url,
            "status_code": hop.status_code,
            "location": hop.headers.get("Location", ""),
            "server": hop.headers.get("Server", ""),
            "final_url": getattr(hop, "url", ""),
        })

    return chain


def _merge_redirects(existing, new_chain):

    known = {
        (
            item.get("url"),
            item.get("status_code"),
            item.get("location")
        )
        for item in existing
    }

    for item in new_chain:

        marker = (
            item.get("url"),
            item.get("status_code"),
            item.get("location")
        )

        if marker not in known:
            existing.append(item)
            known.add(marker)


def _enumerate_advanced_headers(headers):

    found = {}

    for wanted in ADVANCED_HEADERS:

        wanted_lower = wanted.lower()

        for key, value in headers.items():

            key_lower = key.lower()

            if key_lower == wanted_lower:
                found[key] = value

            elif wanted_lower == "x-amz" and key_lower.startswith("x-amz"):
                found[key] = value

            elif wanted_lower == "x-drupal" and key_lower.startswith("x-drupal"):
                found[key] = value

            elif wanted_lower == "x-varnish" and key_lower.startswith("x-varnish"):
                found[key] = value

    return found


def _parse_raw_http_status(raw_banner):
    if not raw_banner:
        return None
    status_line = raw_banner.splitlines()[0]
    match = re.match(r"^HTTP/\d(?:\.\d)?\s+(\d{3})(?:\s|$)", status_line)
    return int(match.group(1)) if match else None


def socket_banner(
    host,
    port=80,
    use_tls=False,
    path="/",
    local_validation=False,
):

    try:

        clean_host, clean_port = _normalize_host_port(
            host,
            default_port=port
        )

        if not clean_host:
            return ""

        raw_socket = create_pinned_socket(
            clean_host,
            clean_port,
            timeout=SOCKET_TIMEOUT,
            local_validation=local_validation,
        )

        if use_tls:

            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE

            sock = context.wrap_socket(
                raw_socket,
                server_hostname=clean_host
            )

        else:

            sock = raw_socket

        host_header = f"[{clean_host}]" if ":" in clean_host else clean_host
        default_port = 443 if use_tls else 80
        if clean_port != default_port:
            host_header = f"{host_header}:{clean_port}"

        request = (
            f"HEAD {path or '/'} HTTP/1.1\r\n"
            f"Host: {host_header}\r\n"
            "User-Agent: Mozilla/5.0\r\n"
            "Accept: */*\r\n"
            "Connection: close\r\n\r\n"
        )

        sock.sendall(request.encode("utf-8"))

        chunks = []

        while True:

            data = sock.recv(4096)

            if not data:
                break

            chunks.append(data)

            if sum(len(chunk) for chunk in chunks) >= 16384:
                break

        sock.close()

        return b"".join(chunks).decode(
            "utf-8",
            errors="ignore"
        )

    except Exception:

        return ""


def _parse_raw_headers(raw_banner):

    headers = {}

    if not raw_banner:
        return headers

    for line in raw_banner.splitlines():

        if ":" not in line:
            continue

        key, value = line.split(":", 1)

        key = key.strip()
        value = value.strip()

        if key:
            headers[key] = value

    return headers


def _flatten_certificate_parts(parts):
    flattened = []

    if not parts:
        return flattened

    if isinstance(parts, dict):
        for key, value in parts.items():
            flattened.append(f"{key}={value}")
        return flattened

    for item in parts:
        if isinstance(item, (list, tuple)):
            if len(item) == 2 and not isinstance(item[0], (list, tuple)):
                key, value = item
                flattened.append(f"{key}={value}")
            else:
                for sub_item in item:
                    if isinstance(sub_item, (list, tuple)) and len(sub_item) == 2:
                        key, value = sub_item
                        flattened.append(f"{key}={value}")
        else:
            flattened.append(str(item))

    return flattened


def _inspect_tls_certificate(host, port=443, local_validation_mode=False):

    result = {
        "present": False,
        "metadata_collected": False,
        "metadata_status": "unavailable",
        "verification_status": "unverified",
        "chain_verified": False,
        "hostname_verified": False,
        "subject": "",
        "issuer": "",
        "serial_number": "",
        "not_before": "",
        "not_after": "",
        "subject_alt_names": [],
        "tls_version": "",
        "cipher": "",
        "sha256": "",
        "verification_error": None,
    }

    try:
        pinned_address = resolve_pinned_address(
            host,
            port,
            local_validation=local_validation_mode,
        )
    except (OSError, ScopeValidationError, ValueError) as error:
        result["verification_error"] = type(error).__name__
        result["error"] = str(error)
        return result

    def collect_metadata(context, verified):
        with create_pinned_socket(
            host,
            port,
            timeout=SOCKET_TIMEOUT,
            pinned_address=pinned_address,
            local_validation=local_validation_mode,
        ) as sock:
            with context.wrap_socket(
                sock,
                server_hostname=host
            ) as tls_sock:
                cert = tls_sock.getpeercert() or {}
                der_cert = tls_sock.getpeercert(binary_form=True)
                result["present"] = bool(der_cert)
                result["metadata_collected"] = bool(der_cert)
                result["metadata_status"] = "available" if der_cert else "unavailable"
                result["verification_status"] = "verified" if verified else "unverified"
                result["chain_verified"] = bool(verified)
                result["hostname_verified"] = bool(verified)
                result["tls_version"] = tls_sock.version() or ""
                cipher = tls_sock.cipher()
                if cipher:
                    result["cipher"] = " / ".join(
                        str(part)
                        for part in cipher
                    )

                if der_cert:
                    result["sha256"] = hashlib.sha256(
                        der_cert
                    ).hexdigest()

                subject_parts = _flatten_certificate_parts(cert.get("subject", []))
                issuer_parts = _flatten_certificate_parts(cert.get("issuer", []))

                result["subject"] = ", ".join(subject_parts) or "Unavailable"
                result["issuer"] = ", ".join(issuer_parts) or "Unavailable"
                result["serial_number"] = cert.get("serialNumber") or cert.get("serial") or "Unavailable"
                result["not_before"] = cert.get("notBefore") or "Unavailable"
                result["not_after"] = cert.get("notAfter") or "Unavailable"

                sans = []

                for key, value in cert.get("subjectAltName", []):
                    if key.lower() == "dns":
                        sans.append(value)
                result["subject_alt_names"] = sans

    try:
        collect_metadata(ssl.create_default_context(), verified=True)
    except ScopeValidationError as scope_error:
        result["verification_error"] = type(scope_error).__name__
        result["error"] = str(scope_error)
        return result
    except (OSError, ssl.SSLError, ValueError) as verified_error:
        result["verification_error"] = type(verified_error).__name__
        unverified_context = ssl.create_default_context()
        unverified_context.check_hostname = False
        unverified_context.verify_mode = ssl.CERT_NONE
        try:
            collect_metadata(unverified_context, verified=False)
        except ScopeValidationError as scope_error:
            result["error"] = str(scope_error)
        except (OSError, ssl.SSLError, ValueError) as metadata_error:
            result["error"] = type(metadata_error).__name__

    return result


def _detect_named_signatures(signature_map, evidence_text):

    detected = []

    evidence = _lower(evidence_text)

    for name, patterns in signature_map.items():

        for pattern in patterns:

            if _lower(pattern) in evidence:
                _append_unique(detected, name)
                break

    return detected


def _detect_technologies(headers, raw_banner, body_samples):

    header_text = _build_header_text(headers)
    evidence_sources = [
        ("HTTP Headers", header_text),
        ("Raw Socket Banner", raw_banner or ""),
        ("HTTP Response Body", "\n".join(body_samples))
    ]
    evidence_text = "\n".join(
        [
            header_text,
            raw_banner or "",
            "\n".join(body_samples)
        ]
    )

    evidence_lower = evidence_text.lower()

    detected = []
    frameworks = []
    versions = {}
    version_evidence = {}
    methods = []

    for signature in TECHNOLOGY_SIGNATURES:

        name = signature["name"]

        matched = False

        for pattern in signature["patterns"]:

            if pattern.lower() in evidence_lower:
                matched = True
                break

        if not matched:
            continue

        _append_unique(detected, name)

        if signature["type"] in ("Framework", "Runtime"):
            _append_unique(frameworks, name)

        for source_name, source_text in evidence_sources:
            for version_regex in signature["version_regex"]:
                match = re.search(
                    version_regex,
                    source_text,
                    re.IGNORECASE
                )

                if match:
                    versions[name] = match.group(1).strip()
                    version_evidence[name] = {
                        "product": name,
                        "version": match.group(1).strip(),
                        "source": source_name,
                        "observed_value": match.group(0).strip()
                    }
                    break

            if name in versions:
                break

        methods.append(
            f"Technology Detection: {name}"
        )

    return detected, frameworks, versions, methods, version_evidence


def _detect_reverse_proxy(headers, detected_cdn):

    reasons = []

    via = _safe_header_get(headers, "Via", "")

    if via:
        reasons.append("Via header")

    proxy_headers = [
        "Forwarded",
        "X-Forwarded-For",
        "X-Forwarded-Host",
        "X-Forwarded-Proto",
        "X-Real-IP",
        "X-Cache",
        "X-Served-By",
        "X-Varnish",
        "X-Backend",
        "CF-Ray",
        "Alt-Svc"
    ]

    for header in proxy_headers:

        if _safe_header_get(headers, header, ""):
            reasons.append(header)

    server = _lower(
        _safe_header_get(headers, "Server", "")
    )

    if any(
        marker in server
        for marker in [
            "openresty",
            "nginx",
            "varnish",
            "caddy",
            "envoy",
            "haproxy"
        ]
    ):
        reasons.append("proxy-capable server banner")

    if detected_cdn:
        reasons.append("CDN edge indicators")

    unique_reasons = []

    for reason in reasons:
        _append_unique(unique_reasons, reason)

    if unique_reasons:
        return True, "Detected: " + ", ".join(unique_reasons)

    return False, "Not Detected"


def _extract_server_version(server_banner, detected_versions, technologies):

    if not technologies:
        return "Unknown"

    primary = technologies[0] if isinstance(technologies, (list, tuple)) else technologies
    primary = str(primary or "").strip().casefold()
    for product, version in (detected_versions or {}).items():
        if str(product).strip().casefold() == primary and version:
            return str(version).strip()

    return "Unknown"


def _assess_banner_hidden(headers, technologies, wafs, cdns):

    server = _safe_header_get(
        headers,
        "Server",
        ""
    ).strip()

    if not server:
        return True, "Server header is missing"

    lowered = server.lower()

    if lowered in [
        "cloudflare",
        "akamai",
        "awselb/2.0",
        "awselb",
        "microsoft-iis",
        "nginx",
        "apache"
    ] and (wafs or cdns or technologies):
        return True, "Origin banner appears masked by edge or generic header"

    if "/" not in server and technologies:
        return True, "Server banner omits version details"

    return False, "Server banner exposed"


def _calculate_confidence(
    banner,
    server_version,
    technologies,
    frameworks,
    wafs,
    cdns,
    reverse_proxy_detected,
    tls_certificate,
    advanced_headers,
    detection_methods
):

    score = 0

    if banner and banner != "Hidden/Unknown":
        score += 20

    if server_version and server_version != "Unknown":
        score += 15

    if technologies:
        score += min(25, len(technologies) * 8)

    if frameworks:
        score += min(15, len(frameworks) * 7)

    if wafs:
        score += 10

    if cdns:
        score += 8

    if reverse_proxy_detected:
        score += 5

    if tls_certificate.get("present"):
        score += 7

    score += min(10, len(advanced_headers) * 2)

    score += min(10, len(detection_methods))

    return min(score, 100)


def _extract_html_title(html_text):

    match = re.search(
        r"<title[^>]*>(.*?)</title>",
        html_text or "",
        re.IGNORECASE | re.DOTALL
    )

    if not match:
        return ""

    return re.sub(r"\s+", " ", match.group(1)).strip()


def _extract_meta_generators(html_text):

    generators = []

    for match in re.finditer(
        r"<meta[^>]+name=[\"']generator[\"'][^>]*>",
        html_text or "",
        re.IGNORECASE
    ):

        tag = match.group(0)
        content = re.search(
            r"content=[\"']([^\"']+)[\"']",
            tag,
            re.IGNORECASE
        )

        if content:
            _append_unique(generators, content.group(1).strip())

    return generators


def _extract_html_comments(html_text, limit=20):

    comments = []

    for match in re.finditer(
        r"<!--(.*?)-->",
        html_text or "",
        re.DOTALL
    ):

        comment = re.sub(r"\s+", " ", match.group(1)).strip()

        if comment:
            comments.append(comment)

        if len(comments) >= limit:
            break

    return comments


def _stringify_redirect_chain(redirect_chain):

    if not redirect_chain:
        return ""

    values = []

    for hop in redirect_chain:
        url = hop.get("url") or hop.get("location") or ""
        status = hop.get("status_code") or hop.get("status") or ""
        values.append(f"{url} ↓ {status}".strip(" ↓ "))

    return "\n↓\n".join(values)


def _compact_observed_value(value, max_length=220):

    if isinstance(value, list):
        value = ", ".join(str(item) for item in value if item)

    cleaned = re.sub(r"\s+", " ", str(value or "")).strip()

    if len(cleaned) > max_length:
        return cleaned[:max_length - 3] + "..."

    return cleaned


def collect_multi_source_evidence(
    target=None,
    fingerprint=None,
    response=None
):

    if fingerprint is None and target:
        fingerprint = multi_layer_banner_grab(target)

    fingerprint = fingerprint or {}
    headers = {}
    body_samples = []
    redirect_chain = []
    status_codes = []

    if response is not None:
        _merge_headers(headers, getattr(response, "headers", {}) or {})
        redirect_chain.extend(_extract_redirect_chain(response))

        status_code = getattr(response, "status_code", "")
        if status_code:
            status_codes.append(str(status_code))

        try:
            if response.text:
                body_samples.append(response.text[:8192])
        except Exception:
            pass

    _merge_headers(headers, fingerprint.get("headers") or {})

    if fingerprint.get("body_samples"):
        body_samples.extend(fingerprint.get("body_samples") or [])

    if fingerprint.get("redirect_chain"):
        redirect_chain.extend(fingerprint.get("redirect_chain") or [])

    for layer in fingerprint.get("layer_results") or []:
        status_code = layer.get("status_code")

        if status_code:
            _append_unique(status_codes, str(status_code))

    html_text = "\n".join(
        str(sample or "")
        for sample in body_samples
    )

    meta_generators = _extract_meta_generators(html_text)
    html_comments = _extract_html_comments(html_text)
    page_title = _extract_html_title(html_text)

    security_headers = {}

    for header in [
        "Strict-Transport-Security",
        "Content-Security-Policy",
        "X-Frame-Options",
        "X-Content-Type-Options",
        "Referrer-Policy",
        "Permissions-Policy"
    ]:

        value = _safe_header_get(headers, header, "")

        if value:
            security_headers[header] = value

    evidence = {
        "target": target or fingerprint.get("target", ""),
        "server_header": _safe_header_get(headers, "Server", ""),
        "x_powered_by": _safe_header_get(headers, "X-Powered-By", ""),
        "set_cookie": _safe_header_get(headers, "Set-Cookie", ""),
        "meta_generator": "\n".join(meta_generators),
        "html_comments": "\n".join(html_comments),
        "response_headers": _build_header_text(headers),
        "redirect_chain": _stringify_redirect_chain(redirect_chain),
        "security_headers": _build_header_text(security_headers),
        "page_title": page_title,
        "status_codes": " ".join(status_codes),
        "raw_socket_banner": fingerprint.get("raw_socket_banner", ""),
        "html_text": html_text,
        "headers": headers,
        "meta_generators": meta_generators,
        "html_comment_samples": html_comments,
        "security_header_map": security_headers,
        "redirect_chain_items": redirect_chain,
        "status_code_items": status_codes
    }

    evidence["available_sources"] = [
        key
        for key in [
            "server_header",
            "x_powered_by",
            "set_cookie",
            "meta_generator",
            "html_comments",
            "response_headers",
            "redirect_chain",
            "security_headers",
            "page_title",
            "status_codes",
            "raw_socket_banner",
            "html_text"
        ]
        if _compact_observed_value(evidence.get(key))
    ]

    evidence["details"] = [
        {
            "Source": "Server Header",
            "Observed Value": _compact_observed_value(
                evidence["server_header"]
            )
        },
        {
            "Source": "X-Powered-By",
            "Observed Value": _compact_observed_value(
                evidence["x_powered_by"]
            )
        },
        {
            "Source": "Cookie",
            "Observed Value": _compact_observed_value(
                evidence["set_cookie"]
            )
        },
        {
            "Source": "Meta Generator",
            "Observed Value": _compact_observed_value(
                evidence["meta_generator"]
            )
        },
        {
            "Source": "HTML Comments",
            "Observed Value": _compact_observed_value(
                evidence["html_comments"]
            )
        },
        {
            "Source": "Security Headers",
            "Observed Value": _compact_observed_value(
                evidence["security_headers"]
            )
        },
        {
            "Source": "Page Title",
            "Observed Value": _compact_observed_value(
                evidence["page_title"]
            )
        },
        {
            "Source": "HTTP Status Code",
            "Observed Value": _compact_observed_value(
                evidence["status_codes"]
            )
        },
        {
            "Source": "Redirect Chain",
            "Observed Value": _compact_observed_value(
                evidence["redirect_chain"]
            )
        }
    ]

    return evidence


def match_technology_signatures(
    evidence,
    signatures=None
):

    signatures = signatures or ADAPTIVE_TECHNOLOGY_SIGNATURES
    results = {}

    for technology, indicators in signatures.items():

        matched = []
        missing = []

        for indicator in indicators:

            indicator_match = None

            for source in indicator.get("sources", []):

                source_value = evidence.get(source, "")

                if not source_value:
                    continue

                for pattern in indicator.get("patterns", []):

                    if re.search(
                        pattern,
                        str(source_value),
                        re.IGNORECASE | re.DOTALL
                    ):
                        indicator_match = {
                            "Indicator": indicator.get("label", source),
                            "Source": source,
                            "Observed Value": _compact_observed_value(
                                source_value
                            ),
                            "Pattern": pattern
                        }
                        break

                if indicator_match:
                    break

            if indicator_match:
                matched.append(indicator_match)

            else:
                missing.append({
                    "Indicator": indicator.get("label", indicator.get("id", "")),
                    "Sources Checked": ", ".join(
                        indicator.get("sources", [])
                    )
                })

        results[technology] = {
            "technology": technology,
            "matched_indicators": matched,
            "missing_indicators": missing,
            "matched_count": len(matched),
            "total_indicators": len(indicators)
        }

    return results


def calculate_confidence(signature_match):

    matched_indicators = signature_match.get("matched_indicators") or []
    matched = _count_independent_matched_indicators(matched_indicators) if matched_indicators else signature_match.get("matched_count", 0)
    total = signature_match.get("total_indicators", 0)

    if matched <= 0 or total <= 0:
        return None

    return round((matched / total) * 100)


def _count_independent_matched_indicators(matched_indicators):
    """Count distinct evidence groups, collapsing fields from one HTTP response."""
    groups = set()
    for index, indicator in enumerate(matched_indicators or []):
        source = str(indicator.get("Source") or "").strip().lower()
        if source in {
            "server_header", "x_powered_by", "set_cookie", "response_headers",
            "security_headers", "html_text", "page_title", "meta_generator",
            "html_comments", "redirect_chain", "status_codes",
        }:
            family = "http_response"
        elif "tls" in source or "certificate" in source:
            family = "tls"
        elif "socket" in source:
            family = "socket"
        elif "nmap" in source:
            family = "nmap"
        else:
            family = source or f"unknown:{index}"
        groups.add(family)
    return len(groups)


def _confidence_level(score):

    if score is None:
        return "Unknown"

    if score <= 30:
        return "Very Low"

    if score <= 50:
        return "Low"

    if score <= 70:
        return "Medium"

    if score <= 90:
        return "High"

    return "Very High"


def generate_confidence_report(
    evidence=None,
    signature_matches=None,
    fingerprint=None
):

    evidence = evidence or collect_multi_source_evidence(
        fingerprint=fingerprint
    )
    signature_matches = signature_matches or match_technology_signatures(
        evidence
    )

    fingerprint = fingerprint or {}
    protection_layers = []

    for value in [
        fingerprint.get("detected_waf", ""),
        fingerprint.get("detected_cdn", "")
    ]:

        for item in str(value or "").split(","):

            cleaned = item.strip()

            if cleaned and cleaned.lower() != "none":
                _append_unique(protection_layers, cleaned)

    if protection_layers:
        return {
            "status": "origin_hidden",
            "detected_technology": "Origin Server Hidden",
            "protection_layer": ", ".join(protection_layers),
            "technology_confidence": "Reduced",
            "reason": "Origin server is masked by a reverse proxy.",
            "evidence": evidence,
            "evidence_details": evidence.get("details", []),
            "matches": signature_matches,
            "ranked_matches": []
        }

    ranked_matches = []

    for technology, match in signature_matches.items():

        score = calculate_confidence(match)

        if score is None:
            continue

        ranked_matches.append({
            "technology": technology,
            "confidence_score": score,
            "confidence_level": _confidence_level(score),
            "matched_count": match.get("matched_count", 0),
            "independent_source_count": _count_independent_matched_indicators(match.get("matched_indicators", [])),
            "total_indicators": match.get("total_indicators", 0),
            "matched_indicators": match.get("matched_indicators", []),
            "missing_indicators": match.get("missing_indicators", [])
        })

    ranked_matches.sort(
        key=lambda item: (
            item["independent_source_count"],
            item["confidence_score"],
            item["matched_count"],
            item["technology"]
        ),
        reverse=True
    )

    if not ranked_matches:
        return {
            "status": "unknown",
            "detected_technology": "Technology Unknown",
            "reason": "Insufficient evidence collected.",
            "evidence": evidence,
            "evidence_details": evidence.get("details", []),
            "matches": signature_matches,
            "ranked_matches": []
        }

    top_match = ranked_matches[0]
    corroborating_sources = {
        item.get("Source", "")
        for item in top_match.get("matched_indicators", [])
        if item.get("Source")
    }
    reason_sources = ", ".join(sorted(corroborating_sources)) if corroborating_sources else "available evidence"

    matched_observations = top_match.get("matched_indicators", [])
    has_server_header_match = any(
        str(item.get("Source") or "").strip().lower() == "server_header"
        for item in matched_observations
    )
    if top_match.get("independent_source_count", 0) >= 2 or has_server_header_match or top_match.get("confidence_score", 0) >= 40:
        return {
            "status": "detected",
            "detected_technology": top_match["technology"],
            "confidence_score": top_match["confidence_score"],
            "confidence_level": top_match["confidence_level"],
            "matched_count": top_match["matched_count"],
            "total_indicators": top_match["total_indicators"],
            "matched_indicators": top_match["matched_indicators"],
            "missing_indicators": top_match["missing_indicators"],
            "reason": f"Technology identified using: {reason_sources}",
            "evidence": evidence,
            "evidence_details": evidence.get("details", []),
            "matches": signature_matches,
            "ranked_matches": ranked_matches
        }

    return {
        "status": "unknown",
        "detected_technology": "Technology Unknown",
        "reason": "Insufficient evidence collected.",
        "evidence": evidence,
        "evidence_details": evidence.get("details", []),
        "matches": signature_matches,
        "ranked_matches": ranked_matches
    }


def _empty_banner_result(target, error_message=""):

    return {
        "target": target,
        "normalized_url": normalize_url(target),
        "host": "",
        "banner": "Hidden/Unknown",
        "server_banner": "Hidden/Unknown",
        "server_version": "Unknown",
        "server_version_evidence": {},
        "technology_version_evidence": {},
        "version": "Unknown",
        "technology": "Unknown",
        "technologies": [],
        "framework": "Unknown",
        "frameworks": [],
        "headers": {},
        "advanced_headers": {},
        "inspected_headers": {},
        "detection_methods": [],
        "methods": "",
        "response_time": "Unknown",
        "confidence_score": 0,
        "confidence": 0,
        "waf_detected": False,
        "detected_waf": "None",
        "cdn_detected": False,
        "detected_cdn": "None",
        "reverse_proxy_detected": False,
        "reverse_proxy": "Not Detected",
        "redirect_chain": [],
        "redirects": [],
        "tls_certificate": {},
        "x_powered_by": "-",
        "via": "-",
        "aspnet": "-",
        "banner_hidden": True,
        "banner_hidden_reason": "No banner intelligence collected",
        "technology_guess": "Unknown",
        "raw_socket_banner": "",
        "layer_results": [],
        "error": error_message or "No banner data could be collected"
    }


def multi_layer_banner_grab(target, local_validation_mode=False):

    parts = _parse_target(target)

    if not parts["host"]:
        return _empty_banner_result(
            target,
            "Invalid or empty target"
        )

    host = parts["host"]
    tls_port = parts["port"] or 443

    session = requests.Session()
    session.max_redirects = MAX_REDIRECTS

    headers_found = {}
    body_samples = []
    redirect_chain = []
    layer_results = []
    detection_methods = []
    errors = []
    response_times = []

    https_url = _build_url(parts, "https")
    http_url = _build_url(parts, "http")
    primary_url = parts["normalized"]

    # Layer 1: HTTPS GET
    try:

        response, elapsed_ms = _request_layer(
            session,
            "GET",
            https_url,
            allow_redirects=True,
            local_validation_mode=local_validation_mode,
        )

        response_times.append(elapsed_ms)
        _merge_headers(headers_found, response.headers)
        _merge_redirects(
            redirect_chain,
            _extract_redirect_chain(response)
        )

        if response.text:
            body_samples.append(response.text[:4096])

        detection_methods.append("Layer 1 HTTPS GET")

        layer_results.append({
            "layer": "HTTPS GET",
            "url": https_url,
            "requested_url": https_url,
            "final_url": getattr(response, "url", https_url),
            "status_code": response.status_code,
            "response_time_ms": elapsed_ms
        })

    except Exception as error:

        errors.append(f"HTTPS GET failed: {error}")
        layer_results.append({
            "layer": "HTTPS GET",
            "url": https_url,
            "status": "inconclusive",
            "requested_url": https_url,
            "final_url": https_url,
            "status_code": None,
            "error": type(error).__name__,
        })

    # Layer 2: HTTP GET
    try:

        response, elapsed_ms = _request_layer(
            session,
            "GET",
            http_url,
            allow_redirects=True,
            local_validation_mode=local_validation_mode,
        )

        response_times.append(elapsed_ms)
        _merge_headers(headers_found, response.headers)
        _merge_redirects(
            redirect_chain,
            _extract_redirect_chain(response)
        )

        if response.text:
            body_samples.append(response.text[:4096])

        detection_methods.append("Layer 2 HTTP GET")

        layer_results.append({
            "layer": "HTTP GET",
            "url": http_url,
            "requested_url": http_url,
            "final_url": getattr(response, "url", http_url),
            "status_code": response.status_code,
            "response_time_ms": elapsed_ms
        })

    except Exception as error:

        errors.append(f"HTTP GET failed: {error}")
        layer_results.append({
            "layer": "HTTP GET",
            "url": http_url,
            "requested_url": http_url,
            "final_url": http_url,
            "status_code": None,
            "status": "inconclusive",
            "error": type(error).__name__,
        })

    # Layer 3: HEAD Request
    try:

        response, elapsed_ms = _request_layer(
            session,
            "HEAD",
            primary_url,
            allow_redirects=True,
            local_validation_mode=local_validation_mode,
        )

        response_times.append(elapsed_ms)
        _merge_headers(headers_found, response.headers)
        _merge_redirects(
            redirect_chain,
            _extract_redirect_chain(response)
        )

        detection_methods.append("Layer 3 HEAD Request")

        layer_results.append({
            "layer": "HEAD",
            "url": primary_url,
            "requested_url": primary_url,
            "final_url": getattr(response, "url", primary_url),
            "status_code": response.status_code,
            "response_time_ms": elapsed_ms
        })

    except Exception as error:

        errors.append(f"HEAD failed: {error}")
        layer_results.append({
            "layer": "HEAD",
            "url": primary_url,
            "requested_url": primary_url,
            "final_url": primary_url,
            "status_code": None,
            "status": "inconclusive",
            "error": type(error).__name__,
        })

    # Layer 4: OPTIONS Request
    try:

        response, elapsed_ms = _request_layer(
            session,
            "OPTIONS",
            primary_url,
            allow_redirects=True,
            local_validation_mode=local_validation_mode,
        )

        response_times.append(elapsed_ms)
        _merge_headers(headers_found, response.headers)

        detection_methods.append("Layer 4 OPTIONS Request")

        layer_results.append({
            "layer": "OPTIONS",
            "url": primary_url,
            "requested_url": primary_url,
            "final_url": getattr(response, "url", primary_url),
            "status_code": response.status_code,
            "response_time_ms": elapsed_ms,
            "allow": response.headers.get("Allow", "")
        })

    except Exception as error:

        errors.append(f"OPTIONS failed: {error}")
        layer_results.append({
            "layer": "OPTIONS",
            "url": primary_url,
            "requested_url": primary_url,
            "final_url": primary_url,
            "status_code": None,
            "status": "inconclusive",
            "error": type(error).__name__,
        })

    # Layer 5: Raw Socket Banner Grabbing
    parsed_target = parts["parsed"]
    raw_port = parts["port"] or (
        443 if parsed_target.scheme.lower() == "https" else 80
    )
    raw_uses_tls = parsed_target.scheme.lower() == "https"
    raw_banner = socket_banner(
        host,
        port=raw_port,
        use_tls=raw_uses_tls,
        path=parts["path"],
        local_validation=local_validation_mode,
    )

    if raw_banner:

        _merge_headers(
            headers_found,
            _parse_raw_headers(raw_banner)
        )

        detection_methods.append("Layer 5 Raw Socket Banner Grabbing")

        layer_results.append({
            "layer": "Raw Socket",
            "url": primary_url,
            "requested_url": primary_url,
            "final_url": primary_url,
            "status_code": _parse_raw_http_status(raw_banner),
            "tls_verification": "unverified" if raw_uses_tls else "not_applicable",
            "response_time_ms": ""
        })

    else:

        errors.append("Raw socket banner failed or returned no data")
        layer_results.append({
            "layer": "Raw Socket",
            "url": primary_url,
            "requested_url": primary_url,
            "final_url": primary_url,
            "status_code": None,
            "tls_verification": "unverified" if raw_uses_tls else "not_applicable",
            "status": "inconclusive",
            "error": "No raw socket response was collected",
        })

    # Layer 6: Redirect Chain Analysis
    if redirect_chain:
        detection_methods.append("Layer 6 Redirect Chain Analysis")

    # Layer 7: TLS Certificate Inspection
    tls_certificate = _inspect_tls_certificate(
        host,
        tls_port,
        local_validation_mode=local_validation_mode,
    )

    if tls_certificate.get("present"):
        detection_methods.append("Layer 7 TLS Certificate Inspection")

    else:
        errors.append(
            "TLS certificate inspection failed or returned no certificate"
        )

    # Layer 8: Advanced Header Enumeration
    advanced_headers = _enumerate_advanced_headers(headers_found)

    if advanced_headers:
        detection_methods.append("Layer 8 Advanced Header Enumeration")

    header_text = _build_header_text(headers_found)

    technologies, frameworks, versions, tech_methods, version_evidence = _detect_technologies(
        headers_found,
        raw_banner,
        body_samples
    )

    for method in tech_methods:
        _append_unique(detection_methods, method)

    evidence_text = "\n".join(
        [
            header_text,
            raw_banner,
            "\n".join(body_samples)
        ]
    )

    wafs = _detect_named_signatures(
        WAF_SIGNATURES,
        evidence_text
    )

    cdns = _detect_named_signatures(
        CDN_SIGNATURES,
        evidence_text
    )

    if wafs:
        detection_methods.append("Advanced WAF Detection")

    if cdns:
        detection_methods.append("CDN Detection")

    reverse_proxy_detected, reverse_proxy = _detect_reverse_proxy(
        headers_found,
        cdns
    )

    if reverse_proxy_detected:
        detection_methods.append("Reverse Proxy Detection")

    banner = _safe_header_get(
        headers_found,
        "Server",
        "Hidden/Unknown"
    )

    server_version = _extract_server_version(
        banner,
        versions,
        technologies
    )

    banner_hidden, banner_hidden_reason = _assess_banner_hidden(
        headers_found,
        technologies,
        wafs,
        cdns
    )

    if banner_hidden:
        detection_methods.append("Banner Hidden Detection")

    primary_technology = (
        technologies[0]
        if technologies
        else "Unknown"
    )

    primary_framework = (
        frameworks[0]
        if frameworks
        else "Unknown"
    )

    response_time = (
        f"{min(response_times)} ms"
        if response_times
        else "Unknown"
    )

    confidence_score = _calculate_confidence(
        banner,
        server_version,
        technologies,
        frameworks,
        wafs,
        cdns,
        reverse_proxy_detected,
        tls_certificate,
        advanced_headers,
        detection_methods
    )

    inspected_headers = {}

    for header in ADVANCED_HEADERS:
        value = _safe_header_get(headers_found, header, "")
        if value:
            inspected_headers[header] = value

    result = {
        "target": target,
        "normalized_url": primary_url,
        "host": host,
        "banner": banner,
        "server_banner": banner,
        "server_version": server_version,
        "server_version_evidence": version_evidence.get(primary_technology, {}),
        "technology_version_evidence": version_evidence,
        "version": server_version,
        "technology": primary_technology,
        "technologies": technologies,
        "framework": primary_framework,
        "frameworks": frameworks,
        "headers": dict(headers_found),
        "advanced_headers": advanced_headers,
        "inspected_headers": inspected_headers,
        "detection_methods": detection_methods,
        "methods": ", ".join(detection_methods),
        "response_time": response_time,
        "confidence_score": confidence_score,
        "confidence": confidence_score,
        "waf_detected": bool(wafs),
        "detected_waf": ", ".join(wafs) if wafs else "None",
        "cdn_detected": bool(cdns),
        "detected_cdn": ", ".join(cdns) if cdns else "None",
        "reverse_proxy_detected": reverse_proxy_detected,
        "reverse_proxy": reverse_proxy,
        "redirect_chain": redirect_chain,
        "redirects": redirect_chain,
        "tls_certificate": tls_certificate,
        "x_powered_by": _safe_header_get(
            headers_found,
            "X-Powered-By",
            "-"
        ),
        "via": _safe_header_get(
            headers_found,
            "Via",
            "-"
        ),
        "aspnet": (
            _safe_header_get(
                headers_found,
                "X-AspNet-Version",
                ""
            )
            or _safe_header_get(
                headers_found,
                "X-AspNetMvc-Version",
                "-"
            )
        ),
        "banner_hidden": banner_hidden,
        "banner_hidden_reason": banner_hidden_reason,
        "technology_guess": primary_technology,
        "raw_socket_banner": raw_banner,
        "body_samples": body_samples,
        "layer_results": layer_results,
        "errors": errors
    }

    adaptive_evidence = collect_multi_source_evidence(
        target=target,
        fingerprint=result
    )
    adaptive_matches = match_technology_signatures(adaptive_evidence)

    result["adaptive_evidence"] = adaptive_evidence
    result["adaptive_confidence_report"] = generate_confidence_report(
        evidence=adaptive_evidence,
        signature_matches=adaptive_matches,
        fingerprint=result
    )

    if not detection_methods:
        result["error"] = (
            "; ".join(errors[:3])
            if errors
            else "No banner data could be collected"
        )

    return result


# ==========================================================
# SERVER FINGERPRINT BACKWARD-COMPATIBILITY WRAPPER
# ==========================================================

def get_server_fingerprint(url):

    try:

        return multi_layer_banner_grab(url)

    except Exception as e:

        return {
            "error": str(e),
            "banner": "Hidden/Unknown",
            "server_banner": "Hidden/Unknown",
            "server_version": "Unknown",
            "server_version_evidence": {},
            "technology_version_evidence": {},
            "technology": "Unknown",
            "framework": "Unknown",
            "headers": {},
            "detection_methods": [],
            "methods": "",
            "response_time": "Unknown",
            "confidence_score": 0,
            "confidence": 0,
            "waf_detected": False,
            "detected_waf": "None",
            "detected_cdn": "None",
            "reverse_proxy": "Not Detected"
        }


# ==========================================================
# CWE STATIC ANALYZER
# ==========================================================

def _severity_sort_key(finding):
    priority = {
        "CRITICAL": 0,
        "HIGH": 1,
        "MEDIUM": 2,
        "LOW": 3
    }
    return (
        priority.get(safe_regex_text(finding.get("severity", "")).upper(), 4),
        -int(finding.get("confidence", 0)),
        safe_regex_text(finding.get("cwe_id", "")),
        safe_regex_text(finding.get("finding", ""))
    )


def check_cwe_vulnerabilities(
    source_code,
    filename=None
):
    """Return CWE findings while preserving the existing interface.

    The original simple regex-based rules remain available for backward compatibility,
    but this function now delegates to the hybrid rule engine for broader coverage.
    """
    try:
        language_name, _ = detect_source_language(source_code, filename)
        findings = run_hybrid_cwe_analysis(source_code, language_name)

        # Ensure backward-compatible output keys for older UI expectations
        compatible_findings = []
        for finding in findings:
            compatible = {
                "cwe_id": finding.get("cwe_id"),
                "description": finding.get("description"),
                "severity": finding.get("severity"),
                "confidence": finding.get("confidence"),
                "risk": finding.get("risk"),
                "owasp_category": finding.get("owasp_category"),
                "fix": finding.get("fix"),
                "evidence": finding.get("evidence"),
                "finding": finding.get("finding"),
                "occurrence_count": finding.get("occurrence_count", 1)
            }
            compatible_findings.append(compatible)

        return sorted(compatible_findings, key=_severity_sort_key)
    except Exception:
        return []
