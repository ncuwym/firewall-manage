"""
主机管理模块
负责服务器机器列表的增删改查
"""
import json
import os
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import List, Optional

@dataclass
class Host:
    """服务器主机信息"""
    id: str          # 唯一标识
    name: str        # 机器名称
    ip: str          # 服务器 IP
    port: int        # SSH 端口
    username: str    # 登录用户名
    password: str    # 登录密码
    remark: str      # 备注信息
    
    @classmethod
    def create(cls, name: str, ip: str, port: int = 22, 
               username: str = "root", password: str = "", 
               remark: str = "") -> "Host":
        """创建新主机"""
        import uuid
        return cls(
            id=str(uuid.uuid4())[:8],
            name=name,
            ip=ip,
            port=port,
            username=username,
            password=password,
            remark=remark
        )


class HostManager:
    """主机管理器"""
    
    def __init__(self, hosts_file: str = None):
        if hosts_file is None:
            hosts_file = Path(__file__).parent / "hosts.json"
        self.hosts_file = hosts_file
        self._hosts: List[Host] = []
        self._load_hosts()
    
    def _load_hosts(self) -> None:
        """加载主机列表"""
        self._hosts = []
        if self.hosts_file.exists():
            try:
                with open(self.hosts_file, 'r', encoding='utf-8') as f:
                    data = json.load(f)
                    for item in data:
                        self._hosts.append(Host(**item))
            except (json.JSONDecodeError, IOError) as e:
                print(f"加载主机列表失败: {e}")
    
    def _save_hosts(self) -> bool:
        """保存主机列表"""
        try:
            with open(self.hosts_file, 'w', encoding='utf-8') as f:
                json.dump([asdict(h) for h in self._hosts], f, indent=4, ensure_ascii=False)
            return True
        except IOError as e:
            print(f"保存主机列表失败: {e}")
            return False
    
    def get_all(self) -> List[Host]:
        """获取所有主机"""
        return self._hosts.copy()
    
    def get_by_id(self, host_id: str) -> Optional[Host]:
        """根据 ID 获取主机"""
        for host in self._hosts:
            if host.id == host_id:
                return host
        return None
    
    def add(self, host: Host) -> bool:
        """添加主机"""
        self._hosts.append(host)
        return self._save_hosts()
    
    def update(self, host: Host) -> bool:
        """更新主机"""
        for i, h in enumerate(self._hosts):
            if h.id == host.id:
                self._hosts[i] = host
                return self._save_hosts()
        return False
    
    def delete(self, host_id: str) -> bool:
        """删除主机"""
        self._hosts = [h for h in self._hosts if h.id != host_id]
        return self._save_hosts()
    
    def get_count(self) -> int:
        """获取主机数量"""
        return len(self._hosts)


if __name__ == "__main__":
    # 测试主机管理
    manager = HostManager()
    print(f"当前主机数量: {manager.get_count()}")
    
    # 测试添加主机
    host = Host.create(
        name="测试服务器",
        ip="192.168.1.100",
        port=22,
        username="root",
        password="password123",
        remark="测试用"
    )
    manager.add(host)
    print(f"添加后主机数量: {manager.get_count()}")
