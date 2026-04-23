"""
配置管理模块
负责 AI 配置的读取和保存
"""
import json
import os
from pathlib import Path

class ConfigManager:
    """AI 配置管理器"""
    
    def __init__(self, config_file: str = None):
        if config_file is None:
            config_file = Path(__file__).parent / "config.json"
        self.config_file = config_file
        self._config = self._load_config()
    
    def _load_config(self) -> dict:
        """加载配置文件"""
        default_config = {
            "base_url": "",
            "api_key": "",
            "model": "gpt-3.5-turbo",
            "timeout": 60
        }
        
        if self.config_file.exists():
            try:
                with open(self.config_file, 'r', encoding='utf-8') as f:
                    return {**default_config, **json.load(f)}
            except (json.JSONDecodeError, IOError):
                return default_config
        return default_config
    
    def save_config(self, base_url: str = None, api_key: str = None, 
                    model: str = None, timeout: int = None) -> bool:
        """保存配置"""
        if base_url is not None:
            self._config["base_url"] = base_url.strip()
        if api_key is not None:
            self._config["api_key"] = api_key.strip()
        if model is not None:
            self._config["model"] = model.strip()
        if timeout is not None:
            self._config["timeout"] = max(10, min(timeout, 300))
        
        try:
            with open(self.config_file, 'w', encoding='utf-8') as f:
                json.dump(self._config, f, indent=4, ensure_ascii=False)
            return True
        except IOError as e:
            print(f"保存配置失败: {e}")
            return False
    
    @property
    def base_url(self) -> str:
        return self._config.get("base_url", "")
    
    @property
    def api_key(self) -> str:
        return self._config.get("api_key", "")
    
    @property
    def model(self) -> str:
        return self._config.get("model", "gpt-3.5-turbo")
    
    @property
    def timeout(self) -> int:
        return self._config.get("timeout", 60)
    
    def is_configured(self) -> bool:
        """检查配置是否完整"""
        return bool(self.base_url and self.api_key)


if __name__ == "__main__":
    # 测试配置管理
    config = ConfigManager()
    print(f"Base URL: {config.base_url}")
    print(f"API Key: {config.api_key[:10] if config.api_key else '未设置'}...")
    print(f"Model: {config.model}")
    print(f"Timeout: {config.timeout}")
