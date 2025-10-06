# Guardian: Secure Code Assistant & Vulnerability Scanner

<div align="center">
  <img src="assets/logo.png" alt="Guardian Logo" width="200"/>
  <br>
  <p>
    <strong>High-performance security analysis and vulnerability detection built with Rust</strong>
  </p>
  <p>
    <a href="#features">Features</a> •
    <a href="#architecture">Architecture</a> •
    <a href="#installation">Installation</a> •
    <a href="#usage">Usage</a> •
    <a href="#integrations">Integrations</a> •
    <a href="#license">License</a>
  </p>
  
  [![Rust](https://img.shields.io/badge/Rust-1.70.0%2B-orange?style=flat-square&logo=rust)](https://www.rust-lang.org/)
  [![OWASP](https://img.shields.io/badge/OWASP-Top%2010-blue?style=flat-square)](https://owasp.org/www-project-top-ten/)
  [![License](https://img.shields.io/badge/License-MIT-green?style=flat-square)](LICENSE)
  [![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg?style=flat-square)](http://makeapullrequest.com)
</div>

## Overview

Guardian is a high-performance security analysis tool designed to detect vulnerabilities in code before they reach production. Built with Rust for maximum performance and memory safety, Guardian provides real-time security feedback directly in your IDE, comprehensive vulnerability scanning based on OWASP Top 10, and intelligent auto-fix suggestions.

Guardian helps development teams:

- **Identify security vulnerabilities** early in the development process
- **Reduce security debt** by preventing new vulnerabilities
- **Educate developers** about secure coding practices
- **Accelerate security reviews** with automated scanning
- **Enforce security policies** across the organization

## Features

### 🛡️ Real-time Security Feedback
- Instant vulnerability detection as you code
- IDE integration with Visual Studio Code, JetBrains IDEs, and more
- Detailed explanations and security context for each finding

### 🔍 OWASP Top 10 Vulnerability Scanning
- Comprehensive detection of common security vulnerabilities
- Language-specific security rules for Java, JavaScript, Python, Ruby, Go, and more
- Custom rule creation for organization-specific security policies

### 📊 Dependency Analysis
- Third-party dependency vulnerability scanning
- Outdated package detection and update recommendations
- License compliance checking

### 🔧 Auto-fix Suggestions
- Intelligent code transformation suggestions for common vulnerabilities
- One-click fixes for simple security issues
- Educational explanations with each fix recommendation

## Architecture

Guardian follows a modular architecture designed for performance, extensibility, and accuracy:

<div align="center">
  <img src="assets/architecture.png" alt="Guardian Architecture" width="800"/>
</div>

### Core Components

- **Parser Engine**: Leverages tree-sitter for accurate and efficient code parsing
- **Rule Engine**: Evaluates parsed code against security rules
- **Vulnerability Detector**: Identifies security issues based on patterns and dataflow
- **Fix Generator**: Creates intelligent fix suggestions using templates and transformations
- **IDE Integration**: Provides real-time feedback through editor plugins
- **CI/CD Integration**: Enables automated scanning in continuous integration pipelines

## Installation

### Prerequisites

- Rust 1.70.0 or higher (for building from source)
- Git

### Using Cargo (Recommended)

```bash
cargo install guardian-scanner
```

### Building from Source

```bash
git clone https://github.com/yourusername/guardian.git
cd guardian
cargo build --release
```

### IDE Extensions

- **VS Code**: Install from [VS Code Marketplace](https://marketplace.visualstudio.com)
- **JetBrains IDEs**: Install from [JetBrains Marketplace](https://plugins.jetbrains.com)
- **Vim/Neovim**: Install using your preferred plugin manager

## Usage

### Command Line Interface

```bash
# Scan a single file
guardian scan path/to/file.js

# Scan a directory
guardian scan --recursive path/to/directory

# Scan with specific ruleset
guardian scan --ruleset owasp-top10 path/to/directory

# Output results in different formats
guardian scan --format json path/to/directory > results.json
```

### Configuration

Create a `.guardian.yml` file in your project root:

```yaml
# Guardian configuration
version: 1

# Specify which rules to include/exclude
rules:
  include:
    - owasp-top10
    - cwe-top25
  exclude:
    - SQL_INJECTION_PARAMETERIZED_QUERIES

# Configure severity thresholds
severity:
  fail_on: high

# Specify paths to ignore
ignore:
  - node_modules/
  - dist/
  - test/fixtures/
```

### GitHub Actions Integration

```yaml
name: Security Scan

on:
  push:
    branches: [ main ]
  pull_request:
    branches: [ main ]

jobs:
  security-scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v3
      - name: Run Guardian Security Scanner
        uses: guardian-security/guardian-action@v1
        with:
          fail_on: high
```

## Integrations

Guardian integrates seamlessly with your development workflow:

### IDE Support
- Visual Studio Code
- JetBrains IDEs (IntelliJ, PyCharm, WebStorm, etc.)
- Vim/Neovim
- Emacs
- Sublime Text

### CI/CD Platforms
- GitHub Actions
- GitLab CI
- Jenkins
- CircleCI
- Travis CI

### Issue Trackers
- Jira
- GitHub Issues
- Linear
- Asana

## Rule Categories

Guardian includes rules for detecting various security vulnerabilities:

- **Injection Flaws**: SQL, NoSQL, OS Command, LDAP injection
- **Authentication Issues**: Broken authentication, session management
- **Sensitive Data Exposure**: Unencrypted data, hardcoded secrets
- **XML External Entities (XXE)**: Unsafe XML processing
- **Broken Access Control**: Improper authorization checks
- **Security Misconfiguration**: Default credentials, error handling
- **Cross-Site Scripting (XSS)**: Reflected, stored, and DOM-based XSS
- **Insecure Deserialization**: Unsafe object deserialization
- **Using Components with Known Vulnerabilities**: Outdated dependencies
- **Insufficient Logging & Monitoring**: Missing audit logs

## Contributing

We welcome contributions! Please see [CONTRIBUTING.md](CONTRIBUTING.md) for details.

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## Acknowledgements

- [tree-sitter](https://tree-sitter.github.io/tree-sitter/) for efficient code parsing
- [OWASP](https://owasp.org/) for security guidelines and best practices
- [Rust Security Team](https://www.rust-lang.org/governance/teams/security) for inspiration and guidance
