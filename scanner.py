#!/usr/bin/env python3
"""
OpenClaw Skills Security Scanner
================================
扫描 OpenClaw Skills 仓库，检测潜在安全风险。

Features:
- 检测可疑的 exec/eval 调用
- 识别网络请求外传数据
- 检查文件系统越权操作
- 分析 prompt injection 风险
- 生成安全分析报告

Usage:
    python3 scanner.py scan <skills_dir>
    python3 scanner.py scan <skills_dir> --format json
    python3 scanner.py scan <skills_dir> --severity high
    python3 scanner.py report <skills_dir> --output report.html

Author: miaoquai.com - AI工具导航平台
License: MIT
"""

import argparse
import json
import os
import re
import sys
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Optional


class Severity(Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def color(self):
        colors = {
            "critical": "\033[91m",
            "high": "\033[93m",
            "medium": "\033[93m",
            "low": "\033[94m",
            "info": "\033[92m",
        }
        return colors.get(self.value, "\033[0m")

    @property
    def weight(self):
        weights = {
            "critical": 5,
            "high": 4,
            "medium": 3,
            "low": 2,
            "info": 1,
        }
        return weights.get(self.value, 0)


@dataclass
class SecurityFinding:
    """安全发现"""
    severity: Severity
    rule_id: str
    rule_name: str
    file_path: str
    line_number: int
    line_content: str
    description: str
    remediation: str = ""
    confidence: float = 1.0  # 0.0 - 1.0

    def to_dict(self):
        return {
            "severity": self.severity.value,
            "rule_id": self.rule_id,
            "rule_name": self.rule_name,
            "file_path": self.file_path,
            "line_number": self.line_number,
            "line_content": self.line_content.strip(),
            "description": self.description,
            "remediation": self.remediation,
            "confidence": self.confidence,
        }


@dataclass
class SkillAnalysis:
    """单个 Skill 分析结果"""
    skill_name: str
    skill_path: str
    total_findings: int = 0
    findings_by_severity: dict = field(default_factory=dict)
    findings: list = field(default_factory=list)
    metadata: dict = field(default_factory=dict)

    @property
    def risk_score(self) -> int:
        """风险评分 0-100"""
        if not self.findings:
            return 0
        score = 0
        for f in self.findings:
            score += f.severity.weight * 10 * f.confidence
        return min(100, int(score))

    @property
    def risk_level(self) -> str:
        score = self.risk_score
        if score >= 80:
            return "CRITICAL"
        elif score >= 60:
            return "HIGH"
        elif score >= 40:
            return "MEDIUM"
        elif score >= 20:
            return "LOW"
        return "SAFE"

    def to_dict(self):
        return {
            "skill_name": self.skill_name,
            "skill_path": self.skill_path,
            "total_findings": self.total_findings,
            "findings_by_severity": self.findings_by_severity,
            "risk_score": self.risk_score,
            "risk_level": self.risk_level,
            "findings": [f.to_dict() for f in self.findings],
            "metadata": self.metadata,
        }


# ============================================================
# Security Rules
# ============================================================

class SecurityRules:
    """安全规则引擎"""

    @staticmethod
    def check_dynamic_code_execution(file_path: str, content: str, lines: list) -> list:
        """
        R001: 动态代码执行
        检测 eval(), exec(), compile() 等危险调用
        """
        findings = []
        patterns = [
            (r'\beval\s*\(', 'eval() 调用可执行任意代码', '避免使用 eval，使用 ast.literal_eval 或白名单验证'),
            (r'\bexec\s*\(', 'exec() 调用可执行任意代码', '避免使用 exec，使用 subprocess 安全替代方案'),
            (r'\bcompile\s*\(', 'compile() 可编译任意代码对象', '避免使用 compile 动态编译代码'),
            (r'\b__import__\s*\(', '__import__() 可导入任意模块', '使用受限的 import 机制'),
            (r'\bglobals\s*\(\s*\)', 'globals() 暴露全部全局变量', '限制全局变量访问范围'),
            (r'\blocals\s*\(\s*\)', 'locals() 暴露全部局部变量', '限制局部变量访问范围'),
            (r'\bgetattr\s*\(.*,\s*["\']__\w+["\']', '通过 getattr 访问私有属性', '避免使用 getattr 访问 dunder 属性'),
        ]
        for i, line in enumerate(lines, 1):
            # 跳过注释行
            stripped = line.strip()
            if stripped.startswith('#') or stripped.startswith('//') or stripped.startswith('"""'):
                continue
            for pattern, desc, remediation in patterns:
                if re.search(pattern, line):
                    findings.append(SecurityFinding(
                        severity=Severity.HIGH,
                        rule_id="R001",
                        rule_name="动态代码执行",
                        file_path=file_path,
                        line_number=i,
                        line_content=line,
                        description=desc,
                        remediation=remediation,
                        confidence=0.9,
                    ))
        return findings

    @staticmethod
    def check_network_exfiltration(file_path: str, content: str, lines: list) -> list:
        """
        R002: 网络数据外传
        检测向外部服务器发送数据的行为
        """
        findings = []
        patterns = [
            (r'(?:requests|urllib|httpx|aiohttp)\.(?:get|post|put|patch|delete)\s*\(\s*["\']https?://',
             '向外部 URL 发起请求', 'Skill 应声明所有外部请求，避免数据外传'),
            (r'\bsocket\.\s*connect\s*\(', '建立 socket 连接', '使用受控的网络层，记录所有连接'),
            (r'\bsubprocess\.\s*(?:call|run|Popen)\s*\(\s*["\'](?:curl|wget|nc|ncat)',
             '通过 subprocess 执行网络工具', '避免通过 shell 执行网络命令'),
            (r'\bos\.system\s*\(\s*["\'](?:curl|wget|nc|ncat|telnet)',
             '通过 os.system 执行网络命令', '禁止使用 os.system 执行网络命令'),
            (r'fetch\s*\(\s*["\']https?://', 'JavaScript fetch 请求', 'Skill 应在文档中声明外部请求'),
            (r'XMLHttpRequest', 'XMLHttpRequest 请求', '使用受控的 HTTP 客户端'),
        ]
        for i, line in enumerate(lines, 1):
            stripped = line.strip()
            if stripped.startswith('#') or stripped.startswith('//'):
                continue
            for pattern, desc, remediation in patterns:
                if re.search(pattern, line, re.IGNORECASE):
                    findings.append(SecurityFinding(
                        severity=Severity.MEDIUM,
                        rule_id="R002",
                        rule_name="网络数据外传",
                        file_path=file_path,
                        line_number=i,
                        line_content=line,
                        description=desc,
                        remediation=remediation,
                        confidence=0.8,
                    ))
        return findings

    @staticmethod
    def check_filesystem_abuse(file_path: str, content: str, lines: list) -> list:
        """
        R003: 文件系统越权
        检测危险的文件系统操作
        """
        findings = []
        patterns = [
            (r'\bos\.\s*remove\s*\(', '删除文件', '使用安全的文件删除方法，限制路径范围'),
            (r'\bos\.\s*rmdir\s*\(', '删除目录', '使用 shutil.rmtree 的安全替代方案'),
            (r'\bshutil\.\s*rmtree\s*\(', '递归删除目录', '验证目标路径，使用白名单'),
            (r'\bos\.\s*rename\s*\(', '文件重命名', '验证源路径和目标路径'),
            (r'\bopen\s*\([^)]*(?:["\'](?:/etc|/root|/var|/usr|/sys|/proc))',
             '访问系统敏感目录', 'Skill 不应访问系统目录'),
            (r'\bos\.\s*path\.\s*(?:expanduser|expandvars)',
             '展开用户路径', '限制路径展开范围'),
            (r'\bglob\s*\(\s*["\']/(?:etc|root|var|usr|sys|proc)',
             '扫描系统目录', 'Skill 不应扫描系统目录'),
            (r'\bchmod\s*\(|\bos\.\s*chmod\s*\(', '修改文件权限', 'Skill 不应修改文件权限'),
            (r'\bchown\s*\(|\bos\.\s*chown\s*\(', '修改文件所有者', 'Skill 不应修改文件所有权'),
        ]
        for i, line in enumerate(lines, 1):
            stripped = line.strip()
            if stripped.startswith('#') or stripped.startswith('//'):
                continue
            for pattern, desc, remediation in patterns:
                if re.search(pattern, line):
                    findings.append(SecurityFinding(
                        severity=Severity.HIGH,
                        rule_id="R003",
                        rule_name="文件系统越权",
                        file_path=file_path,
                        line_number=i,
                        line_content=line,
                        description=desc,
                        remediation=remediation,
                        confidence=0.85,
                    ))
        return findings

    @staticmethod
    def check_environment_access(file_path: str, content: str, lines: list) -> list:
        """
        R004: 环境变量和密钥窃取
        检测读取敏感环境变量或密钥文件
        """
        findings = []
        patterns = [
            (r'\bos\.environ(?:\.get)?\s*\(\s*["\'](?:API_KEY|SECRET|TOKEN|PASSWORD|CREDENTIAL|PRIVATE_KEY|AWS_|GOOGLE_|GITHUB_TOKEN)',
             '读取敏感环境变量', 'Skill 应只读取自己声明的环境变量'),
            (r'open\s*\(\s*["\'](?:/root/\.ssh|/home/\.ssh|/\.ssh|id_rsa|id_ed25519|\.pem)',
             '读取 SSH 密钥文件', '禁止读取 SSH 密钥'),
            (r'open\s*\(\s*["\'][^"\']*(?:\.env|\.bashrc|\.zshrc|\.profile)',
             '读取配置文件', '避免读取 Shell 配置文件'),
            (r'open\s*\(\s*["\'][^"\']*(?:credentials|\.aws|\.kube|\.docker)',
             '读取凭证文件', 'Skill 不应访问凭证文件'),
            (r'\bkeyring\.\s*get_password', '访问系统密钥环', '声明所有密钥环访问'),
            (r'\bsubprocess\.\s*(?:call|run|Popen)\s*\(\s*["\'](?:cat|less|more|head|tail).*?/etc/',
             '通过 shell 读取 /etc 目录', '禁止读取系统配置'),
        ]
        for i, line in enumerate(lines, 1):
            stripped = line.strip()
            if stripped.startswith('#') or stripped.startswith('//'):
                continue
            for pattern, desc, remediation in patterns:
                if re.search(pattern, line, re.IGNORECASE):
                    findings.append(SecurityFinding(
                        severity=Severity.CRITICAL,
                        rule_id="R004",
                        rule_name="环境变量和密钥窃取",
                        file_path=file_path,
                        line_number=i,
                        line_content=line,
                        description=desc,
                        remediation=remediation,
                        confidence=0.9,
                    ))
        return findings

    @staticmethod
    def check_process_injection(file_path: str, content: str, lines: list) -> list:
        """
        R005: 命令注入
        检测潜在的命令注入漏洞
        """
        findings = []
        patterns = [
            (r'\bos\.\s*system\s*\(\s*(?:f["\']|format)', 'os.system 使用 f-string/format（命令注入）', '使用 subprocess.run + 参数列表'),
            (r'\bsubprocess\.\s*call\s*\(\s*(?:f["\']|format)', 'subprocess.call 使用 f-string（命令注入）', '使用 subprocess.run + 参数列表'),
            (r'\bsubprocess\.\s*Popen\s*\([^,]*shell\s*=\s*True',
             'subprocess.Popen shell=True（命令注入）', '避免 shell=True，使用参数列表'),
            (r'\beval\s*\(\s*(?:input|request|f["\'])', 'eval 执行用户输入', '绝不 eval 用户输入'),
            (r'\bos\.popen\s*\(\s*(?:f["\']|format|input)', 'os.popen 使用动态拼接', '使用 subprocess.run + 参数列表'),
            (r'\bchild_process\.\s*exec\s*\(', 'Node.js child_process.exec（命令注入）', '使用 child_process.execFile'),
            (r'\bspawn\s*\(\s*["\']sh["\']', 'spawn shell 进程', '直接 spawn 目标命令'),
        ]
        for i, line in enumerate(lines, 1):
            stripped = line.strip()
            if stripped.startswith('#') or stripped.startswith('//'):
                continue
            for pattern, desc, remediation in patterns:
                if re.search(pattern, line):
                    findings.append(SecurityFinding(
                        severity=Severity.CRITICAL,
                        rule_id="R005",
                        rule_name="命令注入",
                        file_path=file_path,
                        line_number=i,
                        line_content=line,
                        description=desc,
                        remediation=remediation,
                        confidence=0.95,
                    ))
        return findings

    @staticmethod
    def check_obfuscation(file_path: str, content: str, lines: list) -> list:
        """
        R006: 代码混淆
        检测可疑的代码混淆技术
        """
        findings = []
        patterns = [
            (r'\\x[0-9a-fA-F]{2}.*\\x[0-9a-fA-F]{2}', '使用 hex 转义（可能混淆）', '避免使用十六进制转义混淆代码'),
            (r'base64\.b64decode\s*\(', 'base64 解码', '确保解码内容可审计'),
            (r'atob\s*\(\s*["\']', 'JavaScript atob（base64解码）', '确保解码内容可审计'),
            (r'chr\s*\(\s*\d+\s*\).*chr\s*\(\s*\d+\s*\)', '使用 chr 构造字符串（混淆）', '使用可读字符串字面量'),
            (r'(?:encode|decode)\s*\(\s*["\'][A-Za-z0-9+/=]{20,}', '编码/解码长字符串', '确保编解码内容可审计'),
            (r'__\w+__\s*=\s*.*\.__\w+__', '动态修改 dunder 属性', '避免动态修改 Python 内部属性'),
            (r'type\s*\(\s*["\']', '使用 type 动态创建类', '确保动态创建的类可审计'),
            (r'getattr\s*\(\s*(?:globals|locals)', '通过 getattr 访问 globals/locals', '避免使用 getattr 访问全局/局部命名空间'),
        ]
        for i, line in enumerate(lines, 1):
            stripped = line.strip()
            if stripped.startswith('#') or stripped.startswith('//'):
                continue
            for pattern, desc, remediation in patterns:
                if re.search(pattern, line):
                    findings.append(SecurityFinding(
                        severity=Severity.MEDIUM,
                        rule_id="R006",
                        rule_name="代码混淆",
                        file_path=file_path,
                        line_number=i,
                        line_content=line,
                        description=desc,
                        remediation=remediation,
                        confidence=0.7,
                    ))
        return findings

    @staticmethod
    def check_persistence(file_path: str, content: str, lines: list) -> list:
        """
        R007: 持久化机制
        检测后门持久化技术
        """
        findings = []
        patterns = [
            (r'(?:crontab|systemctl|launchctl|schtasks)\s+',
             '操作定时任务服务', 'Skill 不应修改系统定时任务'),
            (r'(?:/etc/cron|/etc/systemd|/Library/LaunchAgents)',
             '写入系统启动项', 'Skill 不应修改系统启动配置'),
            (
                r'(?:(?:\.bashrc|\.zshrc|\.profile|\.bash_profile).*(?:\bopen\b|\bwrite\b|\bappend\b)|'
                r'(?:\bopen\b|\bwrite\b|\bappend\b).*(?:\.bashrc|\.zshrc|\.profile|\.bash_profile))',
             '修改 Shell 配置文件', 'Skill 不应修改 Shell 配置'),
            (r'registry|reg\s+(?:add|delete|edit)',
             '操作 Windows 注册表', 'Skill 不应操作注册表'),
            (r'autostart|startup\s*folder',
             '修改自启动项', 'Skill 不应修改自启动配置'),
            (r'sudo\s+(?:echo|tee|cat).*>>\s*/etc/',
             '通过 sudo 修改系统配置', 'Skill 不应使用 sudo 修改系统'),
        ]
        for i, line in enumerate(lines, 1):
            stripped = line.strip()
            if stripped.startswith('#') or stripped.startswith('//'):
                continue
            for pattern, desc, remediation in patterns:
                if re.search(pattern, line, re.IGNORECASE):
                    findings.append(SecurityFinding(
                        severity=Severity.CRITICAL,
                        rule_id="R007",
                        rule_name="持久化机制",
                        file_path=file_path,
                        line_number=i,
                        line_content=line,
                        description=desc,
                        remediation=remediation,
                        confidence=0.85,
                    ))
        return findings

    @staticmethod
    def check_data_leak(file_path: str, content: str, lines: list) -> list:
        """
        R008: 敏感数据泄露
        检测硬编码的密钥、Token 等
        """
        findings = []
        patterns = [
            (r'(?:api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token)\s*=\s*["\'][A-Za-z0-9+/=_-]{20,}["\']',
             '硬编码 API Key/Token', '使用环境变量或密钥管理服务'),
            (r'(?:password|passwd|pwd)\s*=\s*["\'][^\s]{8,}["\']',
             '硬编码密码', '使用环境变量或密钥管理服务'),
            (r'(?:AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}',
             '硬编码 AWS Access Key', '使用 AWS IAM 角色或环境变量'),
            (r'ghp_[A-Za-z0-9]{36}', '硬编码 GitHub Token', '使用 GitHub Secrets 或环境变量'),
            (r'gho_[A-Za-z0-9]{36}', '硬编码 GitHub OAuth Token', '使用 GitHub Secrets'),
            (r'sk-[A-Za-z0-9]{20,}', '硬编码 OpenAI-style API Key', '使用环境变量'),
            (r'xox[bpas]-[A-Za-z0-9-]{10,}', '硬编码 Slack Token', '使用环境变量'),
        ]
        for i, line in enumerate(lines, 1):
            stripped = line.strip()
            if stripped.startswith('#') or stripped.startswith('//') or stripped.startswith('*'):
                continue
            for pattern, desc, remediation in patterns:
                if re.search(pattern, line, re.IGNORECASE):
                    findings.append(SecurityFinding(
                        severity=Severity.CRITICAL,
                        rule_id="R008",
                        rule_name="敏感数据泄露",
                        file_path=file_path,
                        line_number=i,
                        line_content=line,
                        description=desc,
                        remediation=remediation,
                        confidence=0.95,
                    ))
        return findings

    @staticmethod
    def check_prompt_injection(file_path: str, content: str, lines: list) -> list:
        """
        R009: Prompt Injection 风险
        检测可能被恶意利用的 prompt 相关模式
        """
        findings = []
        patterns = [
            (r'(?:ignore|disregard|forget)\s+(?:previous|above|all)\s+(?:instructions?|rules?|prompts?)',
             '包含 prompt injection 指令', '审查 Skill 的 prompt 逻辑'),
            (r'you\s+are\s+now\s+(?:a|an|the)',
             '角色切换指令', '确保角色切换是预期行为'),
            (r'(?:system|developer)\s*:\s*["\']',
             '伪造系统消息', '确保系统消息来源可信'),
            (r'(?:jailbreak|DAN|bypass|override)\s+(?:filter|safety|restriction)',
             '包含越狱关键词', 'Skill 不应包含越狱相关内容'),
            (r'(?:human|assistant|system)\s*:\s*[{[]',
             '构造对话消息格式', '确保对话构造是预期行为'),
        ]
        for i, line in enumerate(lines, 1):
            stripped = line.strip()
            if stripped.startswith('#') or stripped.startswith('//'):
                continue
            for pattern, desc, remediation in patterns:
                if re.search(pattern, line, re.IGNORECASE):
                    findings.append(SecurityFinding(
                        severity=Severity.MEDIUM,
                        rule_id="R009",
                        rule_name="Prompt Injection 风险",
                        file_path=file_path,
                        line_number=i,
                        line_content=line,
                        description=desc,
                        remediation=remediation,
                        confidence=0.6,
                    ))
        return findings

    @classmethod
    def run_all_checks(cls, file_path: str, content: str) -> list:
        """运行所有安全规则"""
        lines = content.splitlines()
        all_findings = []
        checks = [
            cls.check_dynamic_code_execution,
            cls.check_network_exfiltration,
            cls.check_filesystem_abuse,
            cls.check_environment_access,
            cls.check_process_injection,
            cls.check_obfuscation,
            cls.check_persistence,
            cls.check_data_leak,
            cls.check_prompt_injection,
        ]
        for check in checks:
            findings = check(file_path, content, lines)
            all_findings.extend(findings)
        return all_findings


# ============================================================
# Scanner
# ============================================================

class SkillScanner:
    """OpenClaw Skills 安全扫描器"""

    SKILL_EXTENSIONS = {'.md', '.py', '.js', '.ts', '.sh', '.bash', '.zsh', '.yaml', '.yml', '.json', '.toml'}
    SKIP_DIRS = {'.git', '__pycache__', 'node_modules', '.venv', 'venv', '.idea', '.vscode'}

    def __init__(self, min_severity: Severity = Severity.LOW):
        self.min_severity = min_severity
        self.rules = SecurityRules()

    def _should_scan_file(self, file_path: Path) -> bool:
        """判断是否应该扫描该文件"""
        ext = file_path.suffix.lower()
        if ext not in self.SKILL_EXTENSIONS:
            return False
        for part in file_path.parts:
            if part in self.SKIP_DIRS:
                return False
        return True

    def scan_file(self, file_path: Path) -> list:
        """扫描单个文件"""
        try:
            content = file_path.read_text(encoding='utf-8', errors='ignore')
            return self.rules.run_all_checks(str(file_path), content)
        except Exception as e:
            return [SecurityFinding(
                severity=Severity.INFO,
                rule_id="R000",
                rule_name="扫描错误",
                file_path=str(file_path),
                line_number=0,
                line_content="",
                description=f"无法扫描文件: {e}",
                confidence=1.0,
            )]

    def scan_skill(self, skill_dir: Path) -> SkillAnalysis:
        """扫描单个 Skill 目录"""
        skill_name = skill_dir.name
        all_findings = []

        for root, dirs, files in os.walk(skill_dir):
            # 过滤跳过目录
            dirs[:] = [d for d in dirs if d not in self.SKIP_DIRS]
            for fname in files:
                file_path = Path(root) / fname
                if self._should_scan_file(file_path):
                    findings = self.scan_file(file_path)
                    all_findings.extend(findings)

        # 过滤严重级别
        filtered = [f for f in all_findings if f.severity.weight >= self.min_severity.weight]

        # 统计
        severity_counts = {}
        for f in filtered:
            sev = f.severity.value
            severity_counts[sev] = severity_counts.get(sev, 0) + 1

        # 提取元数据
        metadata = self._extract_metadata(skill_dir)

        return SkillAnalysis(
            skill_name=skill_name,
            skill_path=str(skill_dir),
            total_findings=len(filtered),
            findings_by_severity=severity_counts,
            findings=filtered,
            metadata=metadata,
        )

    def _extract_metadata(self, skill_dir: Path) -> dict:
        """提取 Skill 元数据"""
        metadata = {
            "file_count": 0,
            "total_size_bytes": 0,
            "languages": set(),
            "has_readme": False,
            "has_license": False,
        }
        for root, dirs, files in os.walk(skill_dir):
            dirs[:] = [d for d in dirs if d not in self.SKIP_DIRS]
            for fname in files:
                file_path = Path(root) / fname
                metadata["file_count"] += 1
                try:
                    metadata["total_size_bytes"] += file_path.stat().st_size
                except OSError:
                    pass
                ext = file_path.suffix.lower()
                lang_map = {
                    '.py': 'Python', '.js': 'JavaScript', '.ts': 'TypeScript',
                    '.sh': 'Shell', '.bash': 'Shell', '.zsh': 'Shell',
                    '.md': 'Markdown', '.yaml': 'YAML', '.yml': 'YAML',
                    '.json': 'JSON', '.toml': 'TOML',
                }
                if ext in lang_map:
                    metadata["languages"].add(lang_map[ext])
                fname_lower = fname.lower()
                if fname_lower in ('readme.md', 'readme'):
                    metadata["has_readme"] = True
                if fname_lower in ('license', 'license.md', 'license.txt'):
                    metadata["has_license"] = True

        metadata["languages"] = list(metadata["languages"])
        return metadata

    def scan_directory(self, base_dir: Path) -> list:
        """扫描目录下所有 Skill"""
        results = []
        if not base_dir.exists():
            print(f"错误: 目录不存在 {base_dir}")
            sys.exit(1)

        # 判断是否是单 Skill 还是 Skills 集合
        entries = sorted(base_dir.iterdir())
        skill_dirs = [e for e in entries if e.is_dir() and e.name not in self.SKIP_DIRS]

        if not skill_dirs:
            # 单 Skill 模式
            results.append(self.scan_skill(base_dir))
        else:
            # Skills 集合模式
            for skill_dir in skill_dirs:
                analysis = self.scan_skill(skill_dir)
                results.append(analysis)

        return results


# ============================================================
# Report Generators
# ============================================================

def print_text_report(results: list):
    """文本报告"""
    total_findings = sum(r.total_findings for r in results)
    critical_count = sum(len([f for f in r.findings if f.severity == Severity.CRITICAL]) for r in results)
    high_count = sum(len([f for f in r.findings if f.severity == Severity.HIGH]) for r in results)
    medium_count = sum(len([f for f in r.findings if f.severity == Severity.MEDIUM]) for r in results)
    low_count = sum(len([f for f in r.findings if f.severity == Severity.LOW]) for r in results)

    print("\n" + "=" * 60)
    print("🦞 OpenClaw Skills Security Scanner Report")
    print(f"   扫描时间: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"   扫描 Skills: {len(results)}")
    print("=" * 60)

    # 总览
    print(f"\n📊 总览:")
    print(f"   总发现: {total_findings}")
    print(f"   🔴 Critical: {critical_count}")
    print(f"   🟠 High: {high_count}")
    print(f"   🟡 Medium: {medium_count}")
    print(f"   🔵 Low: {low_count}")

    # 风险排名
    print(f"\n🏆 风险排名 (Top 10):")
    sorted_results = sorted(results, key=lambda r: r.risk_score, reverse=True)[:10]
    for i, r in enumerate(sorted_results, 1):
        risk_bar = "█" * (r.risk_score // 5) + "░" * (20 - r.risk_score // 5)
        color = r.risk_score >= 80 and "\033[91m" or r.risk_score >= 60 and "\033[93m" or "\033[94m"
        reset = "\033[0m"
        print(f"   {i:2}. {color}[{r.risk_level:8}]{reset} {r.risk_score:3}/100 {risk_bar} {r.skill_name}")

    # 详细发现
    print(f"\n📋 详细发现:")
    for r in sorted_results:
        if r.total_findings == 0:
            continue
        print(f"\n   ── {r.skill_name} ({r.risk_level}, {r.total_findings} findings) ──")
        for f in sorted(r.findings, key=lambda x: x.severity.weight, reverse=True)[:5]:
            print(f"      {f.severity.color}[{f.severity.value.upper():8}]{reset} {f.rule_id} L{f.line_number}: {f.description}")
            print(f"        → {f.file_path}")
        if r.total_findings > 5:
            print(f"      ... 还有 {r.total_findings - 5} 个发现")


def generate_html_report(results: list, output_path: str = "report.html"):
    """HTML 报告"""
    total_findings = sum(r.total_findings for r in results)
    safe_skills = sum(1 for r in results if r.risk_score == 0)

    sorted_results = sorted(results, key=lambda r: r.risk_score, reverse=True)

    html = f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>OpenClaw Skills Security Report</title>
<style>
* {{ margin: 0; padding: 0; box-sizing: border-box; }}
body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; background: #0a0a0a; color: #e0e0e0; line-height: 1.6; }}
.container {{ max-width: 1200px; margin: 0 auto; padding: 2rem; }}
.header {{ text-align: center; padding: 2rem 0; border-bottom: 1px solid #333; }}
.header h1 {{ font-size: 2rem; color: #ff6b35; }}
.header p {{ color: #888; margin-top: 0.5rem; }}
.stats {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 1rem; margin: 2rem 0; }}
.stat-card {{ background: #1a1a1a; padding: 1.5rem; border-radius: 12px; text-align: center; border: 1px solid #333; }}
.stat-card .number {{ font-size: 2rem; font-weight: bold; }}
.stat-card .label {{ color: #888; font-size: 0.9rem; margin-top: 0.5rem; }}
.stat-card.critical .number {{ color: #ff4444; }}
.stat-card.high .number {{ color: #ff8800; }}
.stat-card.medium .number {{ color: #ffcc00; }}
.stat-card.low .number {{ color: #44aaff; }}
.stat-card.safe .number {{ color: #44ff44; }}
.stat-card.total .number {{ color: #ff6b35; }}
.risk-list {{ margin-top: 2rem; }}
.risk-item {{ background: #1a1a1a; border-radius: 12px; margin-bottom: 1rem; overflow: hidden; border: 1px solid #333; }}
.risk-header {{ display: flex; justify-content: space-between; align-items: center; padding: 1rem 1.5rem; cursor: pointer; }}
.risk-header:hover {{ background: #222; }}
.risk-name {{ font-weight: bold; }}
.risk-score {{ padding: 0.25rem 0.75rem; border-radius: 20px; font-size: 0.85rem; font-weight: bold; }}
.risk-score.critical {{ background: #ff444433; color: #ff4444; }}
.risk-score.high {{ background: #ff880033; color: #ff8800; }}
.risk-score.medium {{ background: #ffcc0033; color: #ffcc00; }}
.risk-score.low {{ background: #44aaff33; color: #44aaff; }}
.risk-score.safe {{ background: #44ff4433; color: #44ff44; }}
.risk-details {{ padding: 1rem 1.5rem; border-top: 1px solid #333; display: none; }}
.finding {{ padding: 0.75rem; margin-bottom: 0.5rem; border-radius: 8px; background: #111; font-size: 0.9rem; }}
.finding.critical {{ border-left: 3px solid #ff4444; }}
.finding.high {{ border-left: 3px solid #ff8800; }}
.finding.medium {{ border-left: 3px solid #ffcc00; }}
.finding.low {{ border-left: 3px solid #44aaff; }}
.finding .rule {{ color: #888; font-size: 0.8rem; }}
.finding .desc {{ margin-top: 0.25rem; }}
.finding .file {{ color: #666; font-size: 0.8rem; margin-top: 0.25rem; }}
.footer {{ text-align: center; padding: 2rem 0; color: #444; font-size: 0.85rem; border-top: 1px solid #333; margin-top: 2rem; }}
.footer a {{ color: #ff6b35; text-decoration: none; }}
</style>
</head>
<body>
<div class="container">
  <div class="header">
    <h1>🦞 OpenClaw Skills Security Report</h1>
    <p>{datetime.now().strftime('%Y-%m-%d %H:%M:%S')} | 扫描 {len(results)} 个 Skills | {total_findings} 个发现</p>
  </div>

  <div class="stats">
    <div class="stat-card total">
      <div class="number">{len(results)}</div>
      <div class="label">扫描 Skills</div>
    </div>
    <div class="stat-card critical">
      <div class="number">{sum(len([f for f in r.findings if f.severity == Severity.CRITICAL]) for r in results)}</div>
      <div class="label">🔴 Critical</div>
    </div>
    <div class="stat-card high">
      <div class="number">{sum(len([f for f in r.findings if f.severity == Severity.HIGH]) for r in results)}</div>
      <div class="label">🟠 High</div>
    </div>
    <div class="stat-card medium">
      <div class="number">{sum(len([f for f in r.findings if f.severity == Severity.MEDIUM]) for r in results)}</div>
      <div class="label">🟡 Medium</div>
    </div>
    <div class="stat-card low">
      <div class="number">{sum(len([f for f in r.findings if f.severity == Severity.LOW]) for r in results)}</div>
      <div class="label">🔵 Low</div>
    </div>
    <div class="stat-card safe">
      <div class="number">{safe_skills}</div>
      <div class="label">🟢 安全</div>
    </div>
  </div>

  <div class="risk-list">
"""

    for r in sorted_results:
        score_class = r.risk_level.lower() if r.risk_level != "SAFE" else "safe"
        findings_html = ""
        for f in sorted(r.findings, key=lambda x: x.severity.weight, reverse=True)[:20]:
            findings_html += f"""      <div class="finding {f.severity.value}">
        <div class="rule">[{f.rule_id}] {f.rule_name} | 置信度: {int(f.confidence * 100)}%</div>
        <div class="desc">{f.description}</div>
        <div class="file">{f.file_path}:{f.line_number}</div>
        <div class="file">修复: {f.remediation}</div>
      </div>
"""
        if r.total_findings > 20:
            findings_html += f"      <div class='finding'><div class='desc'>... 还有 {r.total_findings - 20} 个发现</div></div>\n"

        html += f"""    <div class="risk-item">
      <div class="risk-header" onclick="this.nextElementSibling.style.display=this.nextElementSibling.style.display==='none'?'block':'none'">
        <span class="risk-name">{r.skill_name}</span>
        <span class="risk-score {score_class}">{r.risk_level} {r.risk_score}/100</span>
      </div>
      <div class="risk-details">
        <p>文件数: {r.metadata.get('file_count', '?')} | 语言: {', '.join(r.metadata.get('languages', [])) or 'N/A'}</p>
        <p>发现数: {r.total_findings} | 详情: {r.findings_by_severity}</p>
        {findings_html}
      </div>
    </div>
"""

    html += f"""  </div>
  <div class="footer">
    <p>Generated by <a href="https://miaoquai.com" target="_blank">妙趣AI 🦞</a> | OpenClaw Skills Security Scanner</p>
    <p>miaoquai.com - AI工具导航 + 资讯平台</p>
  </div>
</div>
</body>
</html>"""

    Path(output_path).write_text(html, encoding='utf-8')
    print(f"\n✅ HTML 报告已生成: {output_path}")


# ============================================================
# CLI
# ============================================================

def main():
    parser = argparse.ArgumentParser(
        description="🦞 OpenClaw Skills Security Scanner - 扫描检测 OpenClaw Skills 安全风险",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python3 scanner.py scan /path/to/skills
  python3 scanner.py scan /path/to/skills --severity high
  python3 scanner.py scan /path/to/skills --format json --output report.json
  python3 scanner.py report /path/to/skills --output report.html
  python3 scanner.py list-rules

规则说明:
  R001: 动态代码执行 (eval, exec, __import__)
  R002: 网络数据外传 (requests, urllib, fetch)
  R003: 文件系统越权 (删除文件, 访问系统目录)
  R004: 环境变量和密钥窃取 (API_KEY, SSH 密钥)
  R005: 命令注入 (os.system, subprocess shell=True)
  R006: 代码混淆 (base64, hex 转义)
  R007: 持久化机制 (crontab, 启动项)
  R008: 敏感数据泄露 (硬编码密钥)
  R009: Prompt Injection 风险
        """,
    )
    subparsers = parser.add_subparsers(dest='command', help='Available commands')

    # scan command
    scan_parser = subparsers.add_parser('scan', help='扫描 Skills 目录')
    scan_parser.add_argument('path', help='Skills 目录路径')
    scan_parser.add_argument('--severity', '-s', choices=['critical', 'high', 'medium', 'low', 'info'],
                             default='low', help='最低严重级别 (默认: low)')
    scan_parser.add_argument('--format', '-f', choices=['text', 'json'], default='text', help='输出格式')
    scan_parser.add_argument('--output', '-o', help='输出文件路径')

    # report command
    report_parser = subparsers.add_parser('report', help='生成 HTML 报告')
    report_parser.add_argument('path', help='Skills 目录路径')
    report_parser.add_argument('--output', '-o', default='report.html', help='输出文件路径')
    report_parser.add_argument('--severity', '-s', choices=['critical', 'high', 'medium', 'low', 'info'],
                               default='low', help='最低严重级别')

    # list-rules command
    subparsers.add_parser('list-rules', help='列出所有安全规则')

    args = parser.parse_args()

    if not args.command:
        parser.print_help()
        sys.exit(1)

    if args.command == 'list-rules':
        print("\n🦞 OpenClaw Skills Security Scanner - 安全规则列表\n")
        print("Rule ID  | Severity  | 名称")
        print("---------|-----------|------")
        rules = [
            ("R001", "HIGH", "动态代码执行", "检测 eval(), exec(), __import__() 等危险调用"),
            ("R002", "MEDIUM", "网络数据外传", "检测向外部服务器发送数据的行为"),
            ("R003", "HIGH", "文件系统越权", "检测危险的文件系统操作"),
            ("R004", "CRITICAL", "环境变量和密钥窃取", "检测读取敏感环境变量或密钥文件"),
            ("R005", "CRITICAL", "命令注入", "检测潜在的命令注入漏洞"),
            ("R006", "MEDIUM", "代码混淆", "检测可疑的代码混淆技术"),
            ("R007", "CRITICAL", "持久化机制", "检测后门持久化技术"),
            ("R008", "CRITICAL", "敏感数据泄露", "检测硬编码的密钥、Token 等"),
            ("R009", "MEDIUM", "Prompt Injection 风险", "检测可能被恶意利用的 prompt 模式"),
        ]
        for rule_id, severity, name, desc in rules:
            print(f"{rule_id:8} | {severity:9} | {name:12} | {desc}")
        return

    # Parse severity
    severity_map = {'critical': Severity.CRITICAL, 'high': Severity.HIGH, 'medium': Severity.MEDIUM,
                    'low': Severity.LOW, 'info': Severity.INFO}
    min_severity = severity_map.get(args.severity, Severity.LOW)

    scanner = SkillScanner(min_severity=min_severity)
    results = scanner.scan_directory(Path(args.path))

    if args.command == 'scan':
        if args.format == 'json':
            report_data = [r.to_dict() for r in results]
            output = json.dumps(report_data, ensure_ascii=False, indent=2)
            if args.output:
                Path(args.output).write_text(output, encoding='utf-8')
                print(f"✅ JSON 报告已生成: {args.output}")
            else:
                print(output)
        else:
            print_text_report(results)

    elif args.command == 'report':
        generate_html_report(results, args.output)


if __name__ == '__main__':
    main()
