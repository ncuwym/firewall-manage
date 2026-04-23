"""
SSH 客户端模块
负责连接 Linux 服务器执行防火墙命令
"""
import paramiko
from typing import Tuple, List, Optional
from dataclasses import dataclass

@dataclass
class SSHResult:
    """SSH 执行结果"""
    success: bool
    stdout: str
    stderr: str
    error: str = ""

class SSHClient:
    """SSH 客户端"""
    
    def __init__(self, host: str, port: int, username: str, password: str, timeout: int = 30):
        self.host = host
        self.port = port
        self.username = username
        self.password = password
        self.timeout = timeout
        self._client: Optional[paramiko.SSHClient] = None
    
    def connect(self) -> Tuple[bool, str]:
        """建立 SSH 连接"""
        try:
            self._client = paramiko.SSHClient()
            self._client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            self._client.connect(
                hostname=self.host,
                port=self.port,
                username=self.username,
                password=self.password,
                timeout=self.timeout,
                banner_timeout=30
            )
            return True, ""
        except paramiko.AuthenticationException:
            return False, "认证失败，请检查用户名和密码"
        except paramiko.SSHException as e:
            return False, f"SSH 连接失败: {str(e)}"
        except Exception as e:
            return False, f"连接异常: {str(e)}"
    
    def disconnect(self) -> None:
        """关闭 SSH 连接"""
        if self._client:
            self._client.close()
            self._client = None
    
    def execute(self, command: str) -> SSHResult:
        """执行命令"""
        if not self._client:
            return SSHResult(False, "", "", "未建立 SSH 连接")
        
        try:
            stdin, stdout, stderr = self._client.exec_command(command, timeout=self.timeout)
            exit_status = stdout.channel.recv_exit_status()
            
            stdout_data = stdout.read().decode('utf-8', errors='replace')
            stderr_data = stderr.read().decode('utf-8', errors='replace')
            
            return SSHResult(
                success=(exit_status == 0),
                stdout=stdout_data,
                stderr=stderr_data,
                error="" if exit_status == 0 else f"命令执行失败 (exit: {exit_status})"
            )
        except Exception as e:
            return SSHResult(False, "", "", f"执行命令异常: {str(e)}")
    
    def __enter__(self):
        """上下文管理器入口"""
        self.connect()
        return self
    
    def __exit__(self, exc_type, exc_val, exc_tb):
        """上下文管理器出口"""
        self.disconnect()
        return False


class FirewallManager:
    """防火墙规则管理器"""
    
    def __init__(self, ssh_client: SSHClient):
        self.ssh = ssh_client
    
    def get_rich_rules(self) -> Tuple[bool, List[str], str]:
        """获取所有防火墙富规则"""
        result = self.ssh.execute("firewall-cmd --list-rich-rules --permanent")
        
        if result.success:
            rules = [r.strip() for r in result.stdout.strip().split('\n') if r.strip()]
            return True, rules, ""
        else:
            return False, [], result.stderr or result.error
    
    def add_rich_rule(self, rule: str) -> Tuple[bool, str]:
        """添加防火墙富规则"""
        # 规则可能包含特殊字符，需要正确转义
        # 先尝试原始命令，如果失败则尝试转义
        cmd = f"firewall-cmd --add-rich-rule='{rule}' --permanent"
        result = self.ssh.execute(cmd)
        
        if result.success:
            return True, ""
        
        # 尝试不同的引号组合
        for quote_rule in [
            f'firewall-cmd --add-rich-rule="{rule}" --permanent',
            f"firewall-cmd --add-rich-rule='{rule}' --permanent",
        ]:
            result = self.ssh.execute(quote_rule)
            if result.success:
                return True, ""
        
        return False, result.stderr or result.error
    
    def remove_rich_rule(self, rule: str) -> Tuple[bool, str]:
        """删除防火墙富规则"""
        cmd = f"firewall-cmd --remove-rich-rule='{rule}' --permanent"
        result = self.ssh.execute(cmd)
        
        if result.success:
            return True, ""
        
        # 尝试不同的引号组合
        for quote_rule in [
            f'firewall-cmd --remove-rich-rule="{rule}" --permanent',
        ]:
            result = self.ssh.execute(quote_rule)
            if result.success:
                return True, ""
        
        return False, result.stderr or result.error
    
    def reload(self) -> Tuple[bool, str]:
        """重新加载防火墙配置"""
        result = self.ssh.execute("firewall-cmd --reload")
        return result.success, result.stderr or result.error


def test_ssh_connection(host: str, port: int, username: str, password: str) -> Tuple[bool, str]:
    """测试 SSH 连接"""
    try:
        with SSHClient(host, port, username, password) as ssh:
            result = ssh.execute("echo 'connection test'")
            if result.success:
                return True, "连接成功"
            else:
                return False, result.error
    except Exception as e:
        return False, str(e)


if __name__ == "__main__":
    # 测试代码（需要真实服务器）
    print("SSH 模块测试需要真实服务器")
