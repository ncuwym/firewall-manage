"""
日志模块
负责记录操作日志
"""
import os
from datetime import datetime
from pathlib import Path
from typing import Optional

class Logger:
    """操作日志记录器"""
    
    def __init__(self, log_file: str = None):
        if log_file is None:
            log_file = Path(__file__).parent / "runtime_log.txt"
        self.log_file = log_file
    
    def _write(self, level: str, message: str) -> None:
        """写入日志"""
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        log_line = f"[{timestamp}] [{level}] {message}\n"
        
        try:
            with open(self.log_file, 'a', encoding='utf-8') as f:
                f.write(log_line)
        except IOError as e:
            print(f"写入日志失败: {e}")
    
    def info(self, message: str) -> None:
        """记录信息日志"""
        self._write("INFO", message)
    
    def warning(self, message: str) -> None:
        """记录警告日志"""
        self._write("WARN", message)
    
    def error(self, message: str) -> None:
        """记录错误日志"""
        self._write("ERROR", message)
    
    def success(self, message: str) -> None:
        """记录成功日志"""
        self._write("SUCCESS", message)
    
    def operation(self, operation: str, target: str, result: str) -> None:
        """记录操作日志"""
        self._write("OP", f"{operation} -> {target}: {result}")
    
    def get_recent_logs(self, lines: int = 100) -> str:
        """获取最近的日志"""
        if not self.log_file.exists():
            return ""
        
        try:
            with open(self.log_file, 'r', encoding='utf-8') as f:
                all_lines = f.readlines()
                return ''.join(all_lines[-lines:])
        except IOError:
            return ""


# 全局日志实例
logger = Logger()
