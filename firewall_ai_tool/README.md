# AI 防火墙规则管理工具

基于 PyQt6 的桌面运维工具，用于统一管理多台 Linux 服务器的 firewalld 富防火墙规则。

## 功能特性

- **机器列表管理**：增删改查服务器信息
- **SSH 远程连接**：通过 paramiko 连接 Linux 服务器
- **AI 规则解析**：调用大模型自动解读防火墙规则含义
- **AI 风险评估**：操作前评估风险等级，提供警告
- **一键启用/停用**：可视化操作，自动 reload 生效
- **操作日志**：记录所有操作，方便审计

## 目录结构

```
firewall_ai_tool/
├── main.py              # 程序入口
├── ui_window.py         # 主界面 UI
├── ssh_client.py        # SSH 连接和防火墙命令
├── ai_api.py            # AI API 调用
├── config_manager.py    # AI 配置管理
├── host_manager.py      # 主机列表管理
├── logger.py            # 日志记录
├── config.json          # AI 配置（自动生成）
├── hosts.json           # 主机列表（自动生成）
└── runtime_log.txt      # 操作日志（自动生成）
```

## 安装依赖

```bash
pip install -r requirements.txt
```

## 运行程序

```bash
python main.py
```

## 使用步骤

1. **配置 AI API**：在左侧面板填入 Base URL、API Key、模型名称，点击"保存配置"
2. **添加服务器**：点击"+"按钮，填写服务器信息
3. **获取规则**：选中服务器，点击"刷新规则"按钮
4. **查看解读**：规则列表会显示 AI 解析的中文含义和风险等级
5. **启用/停用**：选中规则，点击对应按钮，确认后自动执行

## 运行环境

- macOS
- Python 3.8+
- PyQt6
- 目标服务器需开启 SSH 服务

## 注意事项

- 程序不会检测服务器在线状态
- 不支持 iptables，仅支持 firewalld rich-rule
- 所有操作需要 SSH 账号有 firewall-cmd 执行权限
