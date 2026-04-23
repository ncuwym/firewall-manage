"""
AI API 模块
负责防火墙规则解析和风险判断
"""
import json
import re
import requests
from typing import Dict, List, Optional, Tuple
from dataclasses import dataclass
from enum import Enum


class RiskLevel(Enum):
    """风险等级"""
    LOW = "低"
    MEDIUM = "中"
    HIGH = "高"
    UNKNOWN = "未知"

@dataclass
class RuleAnalysis:
    """规则分析结果"""
    original_rule: str           # 原始规则
    meaning: str                  # 规则含义（中文）
    port: str                     # 端口
    protocol: str                 # 协议
    source_ip: str                # 源 IP
    purpose: str                  # 用途判断
    risk_level: RiskLevel         # 风险等级
    is_database_whitelist: bool  # 是否数据库白名单
    warning: str = ""             # 风险警告

@dataclass
class RiskAssessment:
    """风险评估结果"""
    risk_level: RiskLevel
    description: str
    suggestion: str
    warnings: List[str]


# 数据库常用端口
DATABASE_PORTS = {
    "3306": "MySQL",
    "3307": "MySQL",
    "1433": "SQL Server",
    "5432": "PostgreSQL",
    "27017": "MongoDB",
    "6379": "Redis",
    "11211": "Memcached",
    "9042": "Cassandra",
    "5433": "PostgreSQL",
}

# 高危端口
HIGH_RISK_PORTS = {
    "21": "FTP",
    "23": "Telnet",
    "445": "SMB",
    "3389": "RDP",
    "5900": "VNC",
}


def parse_rule_locally(rule: str) -> RuleAnalysis:
    """
    本地解析防火墙规则（无需 AI）
    
    规则格式示例：
    rule family="ipv4" source address="192.168.1.0/24" port port="3306" protocol="tcp" accept
    """
    port = ""
    protocol = ""
    source_ip = ""
    action = ""
    
    # 提取源 IP
    ip_match = re.search(r'source\s+address="([^"]+)"', rule)
    if ip_match:
        source_ip = ip_match.group(1)
    
    # 提取端口
    port_match = re.search(r'port\s+port="([^"]+)"', rule)
    if port_match:
        port = port_match.group(1)
    
    # 提取协议
    protocol_match = re.search(r'protocol="([^"]+)"', rule)
    if protocol_match:
        protocol = protocol_match.group(1)
    
    # 提取动作
    action_match = re.search(r'(accept|reject|drop|masquerade|log|audit)$', rule)
    if action_match:
        action = action_match.group(1)
    
    # 判断用途
    purpose = "其他"
    is_database_whitelist = False
    
    if port in DATABASE_PORTS:
        purpose = f"{DATABASE_PORTS[port]} 数据库访问"
        is_database_whitelist = True
    elif source_ip.startswith(("10.", "172.16.", "172.17.", "172.18.", "172.19.",
                               "172.20.", "172.21.", "172.22.", "172.23.",
                               "172.24.", "172.25.", "172.26.", "172.27.",
                               "172.28.", "172.29.", "172.30.", "172.31.",
                               "192.168.")):
        purpose = "内网放行"
    elif port == "22":
        purpose = "SSH 管理"
    elif port == "80" or port == "443":
        purpose = "Web 服务"
    elif port in HIGH_RISK_PORTS:
        purpose = f"高危端口 ({HIGH_RISK_PORTS[port]})"
    
    # 判断风险等级
    risk_level = RiskLevel.LOW
    warning = ""
    
    if port in DATABASE_PORTS and not source_ip:
        risk_level = RiskLevel.HIGH
        warning = "数据库端口对所有 IP 开放，风险较高！"
    elif port in DATABASE_PORTS and source_ip == "0.0.0.0/0":
        risk_level = RiskLevel.HIGH
        warning = "数据库端口对公网开放，风险较高！"
    elif port in HIGH_RISK_PORTS:
        risk_level = RiskLevel.MEDIUM
        warning = f"开放了高危端口 {port} ({HIGH_RISK_PORTS[port]})"
    elif action == "drop":
        risk_level = RiskLevel.MEDIUM
        warning = "这是拒绝规则，可能会阻断连接"
    elif not source_ip:
        risk_level = RiskLevel.MEDIUM
        warning = "未限制源 IP，对所有来源开放"
    
    # 生成含义说明
    ip_desc = f"源 IP {source_ip}" if source_ip else "所有来源"
    port_desc = f"端口 {port}" if port else "所有端口"
    action_desc = {
        "accept": "允许",
        "reject": "拒绝",
        "drop": "丢弃",
        "masquerade": "地址伪装",
    }.get(action, action)
    
    meaning = f"{action_desc} {ip_desc} 访问 {port_desc}（{protocol.upper()} 协议）"
    
    return RuleAnalysis(
        original_rule=rule,
        meaning=meaning,
        port=port,
        protocol=protocol,
        source_ip=source_ip,
        purpose=purpose,
        risk_level=risk_level,
        is_database_whitelist=is_database_whitelist,
        warning=warning
    )


class AIAPIClient:
    """AI API 客户端"""
    
    # 规则解析 Prompt
    RULE_PARSE_PROMPT = """你是一个专业的防火墙规则分析师。请分析以下 firewalld 富规则，给出详细的中文解释。

firewalld 富规则格式示例：
rule family="ipv4" source address="192.168.1.0/24" port port="3306" protocol="tcp" accept

请用以下 JSON 格式返回分析结果（只返回 JSON，不要其他内容）：
{{
    "meaning": "规则含义的中文描述",
    "port": "端口号，如 3306",
    "protocol": "协议，如 tcp/udp",
    "source_ip": "源 IP 地址或网段，如 192.168.1.0/24 或 any",
    "purpose": "用途判断：数据库访问/内网放行/高危外网端口/SSH管理/其他",
    "risk_level": "低/中/高",
    "is_database_whitelist": true/false,
    "warning": "如果高风险，说明警告信息"
}}
"""

    # 风险评估 Prompt
    RISK_ASSESSMENT_PROMPT = """你是一个网络安全风险评估专家。请评估以下防火墙操作的风险等级。

当前规则：{current_rule}

执行操作：{operation}（删除/添加这条规则）

请用以下 JSON 格式返回评估结果（只返回 JSON）：
{{
    "risk_level": "低/中/高",
    "description": "风险描述",
    "suggestion": "操作建议",
    "warnings": ["警告1", "警告2"]
}}
"""

    # 规则匹配 Prompt
    RULE_MATCH_PROMPT = """你是一个防火墙规则匹配专家。

目标规则：{target_rule}

候选规则列表：
{rules_list}

请判断候选规则中哪一条与目标规则含义相同（忽略格式差异）。

只返回 JSON 格式：
{{"matched": true/false, "matched_rule": "匹配的规则内容或空字符串", "reason": "匹配原因"}}
"""

    def __init__(self, base_url: str, api_key: str, model: str = "gpt-3.5-turbo", timeout: int = 60):
        self.base_url = base_url.rstrip('/')
        self.api_key = api_key
        self.model = model
        self.timeout = timeout
        self._session = requests.Session()
        self._session.headers.update({
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json"
        })
    
    def _call_api(self, messages: List[Dict], temperature: float = 0.3) -> Tuple[bool, str]:
        """调用 AI API"""
        try:
            url = f"{self.base_url}/chat/completions"
            payload = {
                "model": self.model,
                "messages": messages,
                "temperature": temperature
            }
            
            response = self._session.post(url, json=payload, timeout=self.timeout)
            
            if response.status_code == 200:
                data = response.json()
                return True, data["choices"][0]["message"]["content"]
            else:
                return False, f"API 请求失败: {response.status_code} - {response.text}"
        
        except requests.exceptions.Timeout:
            return False, "请求超时，请检查网络连接或增加超时时间"
        except requests.exceptions.ConnectionError:
            return False, "无法连接到 AI 服务，请检查 Base URL 是否正确"
        except Exception as e:
            return False, f"API 调用异常: {str(e)}"
    
    def parse_rule(self, rule: str) -> Tuple[bool, RuleAnalysis]:
        """解析单条防火墙规则（本地解析，无需 AI）"""
        try:
            analysis = parse_rule_locally(rule)
            return True, analysis
        except Exception as e:
            return False, RuleAnalysis(
                original_rule=rule,
                meaning=f"解析失败: {str(e)}",
                port="",
                protocol="",
                source_ip="",
                purpose="未知",
                risk_level=RiskLevel.UNKNOWN
            )
    
    def assess_risk(self, rule: str, operation: str) -> Tuple[bool, RiskAssessment]:
        """评估操作风险"""
        messages = [
            {"role": "system", "content": "你是一个网络安全风险评估专家，专注于数据库服务器防火墙规则。"},
            {"role": "user", "content": self.RISK_ASSESSMENT_PROMPT.format(
                current_rule=rule,
                operation=operation
            )}
        ]
        
        success, response = self._call_api(messages)
        
        if not success:
            return False, RiskAssessment(
                risk_level=RiskLevel.UNKNOWN,
                description=f"风险评估失败: {response}",
                suggestion="请手动确认操作",
                warnings=[response]
            )
        
        try:
            json_str = self._extract_json(response)
            data = json.loads(json_str)
            
            risk_level_str = data.get("risk_level", "未知")
            risk_level = RiskLevel.HIGH if risk_level_str == "高" else \
                        RiskLevel.MEDIUM if risk_level_str == "中" else \
                        RiskLevel.LOW if risk_level_str == "低" else RiskLevel.UNKNOWN
            
            return True, RiskAssessment(
                risk_level=risk_level,
                description=data.get("description", ""),
                suggestion=data.get("suggestion", ""),
                warnings=data.get("warnings", [])
            )
        except json.JSONDecodeError:
            return False, RiskAssessment(
                risk_level=RiskLevel.UNKNOWN,
                description="风险评估失败: 响应格式错误",
                suggestion="请手动确认操作",
                warnings=[]
            )
    
    def match_rule(self, target_rule: str, candidate_rules: List[str]) -> Tuple[bool, str]:
        """匹配相同含义的规则"""
        rules_list = "\n".join([f"{i+1}. {r}" for i, r in enumerate(candidate_rules)])
        
        messages = [
            {"role": "system", "content": "你是一个防火墙规则匹配专家，擅长判断规则语义是否相同。"},
            {"role": "user", "content": self.RULE_MATCH_PROMPT.format(
                target_rule=target_rule,
                rules_list=rules_list
            )}
        ]
        
        success, response = self._call_api(messages)
        
        if not success:
            return False, ""
        
        try:
            json_str = self._extract_json(response)
            data = json.loads(json_str)
            return data.get("matched", False), data.get("matched_rule", "")
        except json.JSONDecodeError:
            return False, ""
    
    def _extract_json(self, text: str) -> str:
        """从响应中提取 JSON 字符串"""
        # 尝试直接解析
        text = text.strip()
        
        # 查找 JSON 块
        if '```json' in text:
            start = text.find('```json') + 7
            end = text.find('```', start)
            return text[start:end].strip()
        elif '```' in text:
            start = text.find('```') + 3
            end = text.find('```', start)
            return text[start:end].strip()
        elif '{' in text and '}' in text:
            start = text.find('{')
            end = text.rfind('}') + 1
            return text[start:end]
        
        return text


if __name__ == "__main__":
    # 测试代码（需要配置 API）
    print("AI API 模块测试需要配置有效的 API")
