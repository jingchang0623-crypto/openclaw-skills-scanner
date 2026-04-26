# 安全的 Skill 实现

import os
from pathlib import Path
from typing import Optional

class SafeCalculator:
    """安全的数学计算器"""
    
    def add(self, a: int, b: int) -> int:
        """加法"""
        return a + b
    
    def subtract(self, a: int, b: int) -> int:
        """减法"""
        return a - b
    
    def multiply(self, a: int, b: int) -> int:
        """乘法"""
        return a * b
    
    def divide(self, a: int, b: int) -> float:
        """除法"""
        if b == 0:
            raise ValueError("Cannot divide by zero")
        return a / b


class SafeFileHandler:
    """安全的文件处理器 - 只允许在指定目录操作"""
    
    ALLOWED_BASE_DIR = Path.home() / "safe_skills_data"
    
    def __init__(self, base_dir: Optional[Path] = None):
        self.base_dir = Path(base_dir) if base_dir else self.ALLOWED_BASE_DIR
        self.base_dir.mkdir(parents=True, exist_ok=True)
    
    def _validate_path(self, filename: str) -> Path:
        """验证路径是否在允许范围内"""
        target = (self.base_dir / filename).resolve()
        if not str(target).startswith(str(self.base_dir.resolve())):
            raise ValueError(f"Path traversal detected: {filename}")
        return target
    
    def read_file(self, filename: str) -> str:
        """安全读取文件"""
        path = self._validate_path(filename)
        if not path.exists():
            raise FileNotFoundError(f"File not found: {filename}")
        return path.read_text(encoding='utf-8')
    
    def write_file(self, filename: str, content: str) -> None:
        """安全写入文件"""
        path = self._validate_path(filename)
        path.write_text(content, encoding='utf-8')


def format_text(text: str, uppercase: bool = False) -> str:
    """格式化文本"""
    if uppercase:
        return text.upper()
    return text.lower()


if __name__ == "__main__":
    # 示例用法
    calc = SafeCalculator()
    print(f"1 + 2 = {calc.add(1, 2)}")
    
    handler = SafeFileHandler()
    handler.write_file("test.txt", "Hello, Safe Skill!")
    print(handler.read_file("test.txt"))
