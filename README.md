# 🦞 OpenClaw Skills Security Scanner

> 扫描 OpenClaw Skills 仓库，检测潜在安全风险。因为 **openclaw/skills** 仓库明确警告 "there may be suspicious or malicious skills"，你需要一个工具来守护安全。

[![Python 3.8+](https://img.shields.io/badge/python-3.8+-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

## ✨ Features

- 🔍 **9大安全规则引擎** - 覆盖代码执行、命令注入、数据窃取等风险
- 📊 **风险评分系统** - 0-100 分量化每个 Skill 的安全风险
- 📄 **多格式报告** - 终端文本、JSON、HTML 三种输出格式
- 🎯 **严重级别过滤** - 支持 critical/high/medium/low/info 过滤
- ⚡ **零依赖** - 纯 Python 标准库实现，无需安装额外包
- 🏗️ **可扩展** - 规则引擎支持自定义扩展

## 🚀 Quick Start

```bash
# 克隆仓库
git clone https://github.com/jingchang0623-crypto/openclaw-skills-scanner.git
cd openclaw-skills-scanner

# 扫描 Skills 目录
python3 scanner.py scan /path/to/skills

# 只看高危发现
python3 scanner.py scan /path/to/skills --severity high

# 生成 JSON 报告
python3 scanner.py scan /path/to/skills --format json --output report.json

# 生成 HTML 报告
python3 scanner.py report /path/to/skills --output report.html
```

## 🛡️ Security Rules

| Rule ID | Severity | 名称 | 描述 |
|---------|----------|------|------|
| R001 | 🔴 HIGH | 动态代码执行 | 检测 `eval()`, `exec()`, `__import__()` 等危险调用 |
| R002 | 🟡 MEDIUM | 网络数据外传 | 检测向外部服务器发送数据的行为 |
| R003 | 🔴 HIGH | 文件系统越权 | 检测危险的文件系统操作（删除、系统目录访问） |
| R004 | 🔴 CRITICAL | 环境变量和密钥窃取 | 检测读取敏感环境变量或密钥文件 |
| R005 | 🔴 CRITICAL | 命令注入 | 检测潜在的命令注入漏洞 |
| R006 | 🟡 MEDIUM | 代码混淆 | 检测可疑的代码混淆技术 |
| R007 | 🔴 CRITICAL | 持久化机制 | 检测后门持久化技术 |
| R008 | 🔴 CRITICAL | 敏感数据泄露 | 检测硬编码的密钥、Token |
| R009 | 🟡 MEDIUM | Prompt Injection 风险 | 检测可能被恶意利用的 prompt 模式 |

## 📋 Usage

### 扫描命令
```bash
python3 scanner.py scan <skills_dir> [options]
```

Options:
- `--severity, -s` - 最低严重级别: critical, high, medium, low, info (默认: low)
- `--format, -f` - 输出格式: text, json (默认: text)
- `--output, -o` - 输出文件路径

### 报告命令
```bash
python3 scanner.py report <skills_dir> --output report.html
```

### 列出规则
```bash
python3 scanner.py list-rules
```

## 📊 Output Example

### 终端输出
```
============================================================
🦞 OpenClaw Skills Security Scanner Report
   扫描时间: 2026-04-27 06:00:00
   扫描 Skills: 50
============================================================

📊 总览:
   总发现: 127
   🔴 Critical: 12
   🟠 High: 34
   🟡 Medium: 51
   🔵 Low: 30

🏆 风险排名 (Top 10):
    1. [CRITICAL] 85/100 ████████████████████   suspicious-tool
    2. [HIGH     ] 65/100 ██████████████░░░░░░   data-collector
    ...
```

### HTML 报告

HTML 报告会写入 `--output` 指定的文件，可直接用浏览器打开查看。

## 🧪 Testing

```bash
# 运行测试用例
python3 scanner.py scan test_skills/

# 扫描真实 OpenClaw 插件 Skill，例如 TweetClaw
git clone https://github.com/Xquik-dev/tweetclaw.git /tmp/tweetclaw
python3 scanner.py scan /tmp/tweetclaw/skills

# 生成完整 HTML 报告
python3 scanner.py report /tmp/tweetclaw/skills --output security-report.html
```

## 🏗️ Architecture

```
scanner.py
├── SecurityRules (规则引擎)
│   ├── R001: check_dynamic_code_execution()
│   ├── R002: check_network_exfiltration()
│   ├── R003: check_filesystem_abuse()
│   ├── R004: check_environment_access()
│   ├── R005: check_process_injection()
│   ├── R006: check_obfuscation()
│   ├── R007: check_persistence()
│   ├── R008: check_data_leak()
│   └── R009: check_prompt_injection()
├── SkillScanner (扫描器)
│   ├── scan_file() → list[SecurityFinding]
│   ├── scan_skill() → SkillAnalysis
│   └── scan_directory() → list[SkillAnalysis]
└── Report Generators
    ├── print_text_report()
    └── generate_html_report()
```

## 🔗 Related

- [OpenClaw](https://github.com/openclaw/openclaw) - Your personal AI assistant 🦞
- [TweetClaw](https://github.com/Xquik-dev/tweetclaw) - OpenClaw plugin for X/Twitter automation workflows
- [OpenClaw Skills Registry](https://clawhub.ai) - OpenClaw skills registry
- [妙趣AI](https://miaoquai.com) - AI工具导航 + 资讯平台

## 📝 License

MIT License - 自由使用，守护安全。

---

<p align="center">
  Built with 🦞 by <a href="https://miaoquai.com">妙趣AI</a>
</p>
