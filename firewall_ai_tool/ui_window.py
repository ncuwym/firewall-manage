"""
防火墙规则管理工具 - 主窗口 UI
基于 PyQt6 构建
"""
import sys
from datetime import datetime
from typing import Optional, List
from PyQt6.QtWidgets import (
    QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
    QSplitter, QListWidget, QListWidgetItem, QPushButton, QLabel,
    QLineEdit, QTextEdit, QGroupBox, QFormLayout, QDialog,
    QMessageBox, QProgressDialog, QScrollArea, QFrame, QCheckBox,
    QSizePolicy, QComboBox, QSpinBox, QInputDialog
)
from PyQt6.QtCore import Qt, QThread, pyqtSignal, QTimer
from PyQt6.QtGui import QFont, QTextCursor

from config_manager import ConfigManager
from host_manager import HostManager, Host
from ssh_client import SSHClient, FirewallManager, test_ssh_connection
from ai_api import AIAPIClient, RuleAnalysis, RiskLevel
from logger import logger


class WorkerThread(QThread):
    """后台工作线程"""
    finished = pyqtSignal(bool, object)  # 使用 object 兼容不同返回类型
    progress = pyqtSignal(str, int)
    
    def __init__(self, task_func, *args, **kwargs):
        super().__init__()
        self.task_func = task_func
        self.args = args
        self.kwargs = kwargs
    
    def run(self):
        try:
            result = self.task_func(*self.args, **self.kwargs)
            self.finished.emit(True, result)
        except Exception as e:
            self.finished.emit(False, str(e))


class RuleCard(QFrame):
    """规则卡片组件（可折叠）"""
    
    expand_requested = pyqtSignal(object)  # 展开时请求 AI 分析
    selection_changed = pyqtSignal(object, bool)  # 选择状态改变信号
    
    def __init__(self, analysis: RuleAnalysis, parent=None):
        super().__init__(parent)
        self.analysis = analysis
        self.expanded = False
        self.ai_analyzed = False  # 是否已 AI 分析过
        self.ai_evaluating = False  # 是否正在 AI 评估中
        self._setup_ui()
        # 初始状态为"待评估"
        self.ai_evaluating = False
        self.ai_analyzed = False
        self._update_risk_label()
        self._collapse()
    
    def _setup_ui(self):
        """设置 UI"""
        self.setFrameStyle(QFrame.Shape.StyledPanel | QFrame.Shadow.Raised)
        self.setLineWidth(1)
        
        main_layout = QVBoxLayout(self)
        main_layout.setContentsMargins(10, 10, 10, 10)
        main_layout.setSpacing(5)
        
        # 标题行：勾选框 + 风险标签 + 原始规则 + 展开按钮
        header_layout = QHBoxLayout()
        header_layout.setSpacing(10)
        
        # 勾选框
        self.checkbox = QCheckBox()
        self.checkbox.setStyleSheet("QCheckBox { margin: 0; }")
        self.checkbox.stateChanged.connect(self._on_checkbox_changed)
        
        # 风险等级标签
        self.risk_label = QLabel()
        self._update_risk_label()
        
        # 原始规则（默认只显示前100字符）
        rule_preview = self.analysis.original_rule[:100] + ("..." if len(self.analysis.original_rule) > 100 else "")
        self.rule_label = QLabel(f"📋 {rule_preview}")
        self.rule_label.setStyleSheet("font-family: monospace; font-size: 12px; color: #fff;")
        self.rule_label.setWordWrap(True)
        self.rule_label.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
        
        # 展开/折叠按钮
        self.expand_btn = QPushButton("▼")
        self.expand_btn.setFixedWidth(30)
        self.expand_btn.setStyleSheet("QPushButton { border: none; font-size: 14px; }")
        self.expand_btn.clicked.connect(self._toggle)
        
        header_layout.addWidget(self.checkbox)
        header_layout.addWidget(self.risk_label)
        header_layout.addWidget(self.rule_label, 1)
        header_layout.addWidget(self.expand_btn)
        main_layout.addLayout(header_layout)
        
        # 展开内容区域（默认隐藏）
        self.detail_widget = QWidget()
        detail_layout = QVBoxLayout(self.detail_widget)
        detail_layout.setContentsMargins(0, 10, 0, 0)
        detail_layout.setSpacing(5)
        
        # 完整原始规则
        full_rule_label = QLabel("📋 完整规则:")
        full_rule_label.setFont(QFont("System", 9, QFont.Weight.Bold))
        full_rule_label.setStyleSheet("color: #ccc;")
        self.full_rule_text = QLabel(self.analysis.original_rule)
        self.full_rule_text.setStyleSheet("background-color: #404040; color: #fff; padding: 8px; border-radius: 3px; font-family: monospace; font-size: 12px;")
        self.full_rule_text.setWordWrap(True)
        self.full_rule_text.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Minimum)
        detail_layout.addWidget(full_rule_label)
        detail_layout.addWidget(self.full_rule_text)
        
        # 规则含义
        meaning_label = QLabel("📝 规则含义:")
        meaning_label.setFont(QFont("System", 9, QFont.Weight.Bold))
        meaning_label.setStyleSheet("color: #ccc;")
        self.meaning_text = QLabel(self.analysis.meaning)
        self.meaning_text.setStyleSheet("color: #fff;")
        self.meaning_text.setWordWrap(True)
        self.meaning_text.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Minimum)
        detail_layout.addWidget(meaning_label)
        detail_layout.addWidget(self.meaning_text)
        
        # 端口和协议
        self.info_label = QLabel()
        self._update_info_label()
        detail_layout.addWidget(self.info_label)
        
        # 用途判断
        self.purpose_label = QLabel(f"🏷️ 用途: {self.analysis.purpose}")
        self.purpose_label.setStyleSheet("color: #fff;")
        if self.analysis.is_database_whitelist:
            self.purpose_label.setStyleSheet("color: #4fc3f7; font-weight: bold;")
        detail_layout.addWidget(self.purpose_label)
        
        # AI 分析结果（默认隐藏）
        self.ai_result_widget = QWidget()
        self.ai_result_widget.setVisible(False)
        self.ai_result_widget.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Minimum)
        ai_layout = QVBoxLayout(self.ai_result_widget)
        ai_layout.setContentsMargins(0, 5, 0, 0)
        ai_layout.setSpacing(3)
        ai_layout.setSizeConstraint(QVBoxLayout.SizeConstraint.SetMinAndMaxSize)
        
        self.ai_risk_label = QLabel()
        self.ai_risk_label.setStyleSheet("padding: 5px; border-radius: 3px;")
        self.ai_risk_label.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Minimum)
        ai_layout.addWidget(self.ai_risk_label)
        
        # 用 QTextEdit 替代 QLabel 确保文本能完整显示
        self.ai_desc_edit = QTextEdit()
        self.ai_desc_edit.setReadOnly(True)
        self.ai_desc_edit.setStyleSheet("color: #fff; background: transparent; border: none;")
        self.ai_desc_edit.setMaximumHeight(100)  # 最大高度
        self.ai_desc_edit.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Minimum)
        ai_layout.addWidget(self.ai_desc_edit)
        
        detail_layout.addWidget(self.ai_result_widget)
        
        # 警告信息
        self.warning_label = QLabel()
        self.warning_label.setStyleSheet("color: #ff6b6b; background-color: rgba(255,0,0,0.1); padding: 5px; border-radius: 3px;")
        self.warning_label.setWordWrap(True)
        self.warning_label.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Minimum)
        self.warning_label.setVisible(False)
        detail_layout.addWidget(self.warning_label)
        
        main_layout.addWidget(self.detail_widget)
        
        self.setMinimumWidth(400)
    
    def _update_risk_label(self):
        """更新风险标签"""
        # 评估中状态
        if self.ai_evaluating:
            self.risk_label.setText("⏳ 评估中")
            self.risk_label.setStyleSheet("color: #1976d2; font-weight: bold; background-color: #e3f2fd; padding: 2px 8px; border-radius: 3px;")
            return
        
        # 未评估状态
        if not self.ai_analyzed:
            self.risk_label.setText("📋 待评估")
            self.risk_label.setStyleSheet("color: #757575; font-weight: bold; background-color: #f5f5f5; padding: 2px 8px; border-radius: 3px;")
            return
        
        # 已评估，显示具体风险
        risk = self.analysis.risk_level
        if risk == RiskLevel.HIGH:
            self.risk_label.setText("🔴 高")
            self.risk_label.setStyleSheet("color: #d32f2f; font-weight: bold; background-color: #ffebee; padding: 2px 8px; border-radius: 3px;")
        elif risk == RiskLevel.MEDIUM:
            self.risk_label.setText("🟡 中")
            self.risk_label.setStyleSheet("color: #f57c00; font-weight: bold; background-color: #fff3e0; padding: 2px 8px; border-radius: 3px;")
        else:
            self.risk_label.setText("🟢 低")
            self.risk_label.setStyleSheet("color: #388e3c; font-weight: bold; background-color: #e8f5e9; padding: 2px 8px; border-radius: 3px;")
    
    def _update_info_label(self):
        """更新信息标签"""
        port = self.analysis.port or 'N/A'
        protocol = self.analysis.protocol or 'N/A'
        source_ip = self.analysis.source_ip or 'N/A'
        self.info_label.setText(f'<span style="color:#fff;">端口:</span> <span style="color:#81d4fa;">{port}</span>  <span style="color:#fff;">协议:</span> <span style="color:#81d4fa;">{protocol}</span>  <span style="color:#fff;">源IP:</span> <span style="color:#81d4fa;">{source_ip}</span>')
    
    def _toggle(self):
        """切换展开/折叠"""
        if self.expanded:
            self._collapse()
        else:
            self._expand()
    
    def _expand(self):
        """展开"""
        self.expanded = True
        self.expand_btn.setText("▲")
        self.rule_label.setText(f"📋 {self.analysis.original_rule}")
        self.detail_widget.setVisible(True)
        
        # 更新布局，确保内容完整显示
        self.detail_widget.updateGeometry()
        self.updateGeometry()
        
        # 首次展开时请求 AI 分析
        if not self.ai_analyzed:
            self.expand_requested.emit(self)
    
    def _collapse(self):
        """折叠"""
        self.expanded = False
        self.expand_btn.setText("▼")
        rule_preview = self.analysis.original_rule[:100] + ("..." if len(self.analysis.original_rule) > 100 else "")
        self.rule_label.setText(f"📋 {rule_preview}")
        self.detail_widget.setVisible(False)
    
    def _on_checkbox_changed(self, state):
        """复选框状态改变"""
        is_checked = state == Qt.CheckState.Checked.value
        self.selection_changed.emit(self, is_checked)
    
    def update_ai_result(self, assessment):
        """更新 AI 分析结果"""
        self.ai_analyzed = True
        
        # 同步更新卡片标题的风险标签，与 AI 评估保持一致
        self.analysis.risk_level = assessment.risk_level
        self._update_risk_label()
        
        # 更新风险标签
        risk = assessment.risk_level
        if risk == RiskLevel.HIGH:
            self.ai_risk_label.setText(f"🔴 AI 评估：高风险 - {assessment.description}")
            self.ai_risk_label.setStyleSheet("background-color: #d32f2f; color: white; padding: 5px; border-radius: 3px;")
        elif risk == RiskLevel.MEDIUM:
            self.ai_risk_label.setText(f"🟡 AI 评估：中风险 - {assessment.description}")
            self.ai_risk_label.setStyleSheet("background-color: #f57c00; color: white; padding: 5px; border-radius: 3px;")
        else:
            self.ai_risk_label.setText(f"🟢 AI 评估：低风险 - {assessment.description}")
            self.ai_risk_label.setStyleSheet("background-color: #388e3c; color: white; padding: 5px; border-radius: 3px;")
        
        # 处理建议文本，确保多项目换行显示
        suggestion_text = assessment.suggestion
        # 将 "1. xxx 2. xxx" 或 "1.xxx 2.xxx" 格式转换为换行
        import re
        suggestion_text = re.sub(r'(\d+[.．])', r'\n\1', suggestion_text)
        suggestion_text = suggestion_text.lstrip('\n')
        self.ai_desc_edit.setPlainText(suggestion_text)
        
        # 显示警告
        if assessment.warnings:
            self.warning_label.setText("⚠️ " + "\n⚠️ ".join(assessment.warnings))
            self.warning_label.setVisible(True)
        
        self.ai_result_widget.setVisible(True)


class HostEditDialog(QDialog):
    """主机编辑对话框"""
    
    def __init__(self, host: Host = None, parent=None):
        super().__init__(parent)
        self.host = host
        self._setup_ui()
        
        if host:
            self.setWindowTitle("编辑主机")
            self._load_host_data()
        else:
            self.setWindowTitle("新增主机")
    
    def _setup_ui(self):
        """设置 UI"""
        self.setMinimumWidth(400)
        layout = QFormLayout(self)
        
        self.name_input = QLineEdit()
        self.ip_input = QLineEdit()
        self.port_input = QSpinBox()
        self.port_input.setRange(1, 65535)
        self.port_input.setValue(22)
        self.username_input = QLineEdit()
        self.username_input.setText("root")
        self.password_input = QLineEdit()
        self.password_input.setEchoMode(QLineEdit.EchoMode.Password)
        self.remark_input = QLineEdit()
        
        layout.addRow("名称:", self.name_input)
        layout.addRow("IP 地址:", self.ip_input)
        layout.addRow("SSH 端口:", self.port_input)
        layout.addRow("用户名:", self.username_input)
        layout.addRow("密码:", self.password_input)
        layout.addRow("备注:", self.remark_input)
        
        # 按钮
        btn_layout = QHBoxLayout()
        self.ok_btn = QPushButton("确定")
        self.cancel_btn = QPushButton("取消")
        self.ok_btn.clicked.connect(self.accept)
        self.cancel_btn.clicked.connect(self.reject)
        btn_layout.addWidget(self.ok_btn)
        btn_layout.addWidget(self.cancel_btn)
        layout.addRow(btn_layout)
    
    def _load_host_data(self):
        """加载主机数据"""
        self.name_input.setText(self.host.name)
        self.ip_input.setText(self.host.ip)
        self.port_input.setValue(self.host.port)
        self.username_input.setText(self.host.username)
        self.password_input.setText(self.host.password)
        self.remark_input.setText(self.host.remark)
    
    def get_host_data(self) -> dict:
        """获取输入的数据"""
        return {
            "name": self.name_input.text().strip(),
            "ip": self.ip_input.text().strip(),
            "port": self.port_input.value(),
            "username": self.username_input.text().strip(),
            "password": self.password_input.text(),
            "remark": self.remark_input.text().strip()
        }
    
    def validate(self) -> bool:
        """验证输入"""
        if not self.name_input.text().strip():
            QMessageBox.warning(self, "提示", "请输入主机名称")
            return False
        if not self.ip_input.text().strip():
            QMessageBox.warning(self, "提示", "请输入 IP 地址")
            return False
        return True


class RiskConfirmDialog(QDialog):
    """风险确认对话框"""
    
    def __init__(self, rule: str, risk_level: RiskLevel, description: str, 
                 warnings: List[str], operation: str, parent=None):
        super().__init__(parent)
        self.risk_level = risk_level
        self.operation = operation
        self._setup_ui(rule, description, warnings)
    
    def _setup_ui(self, rule: str, description: str, warnings: List[str]):
        """设置 UI"""
        self.setWindowTitle("操作风险确认")
        self.setMinimumWidth(500)
        layout = QVBoxLayout(self)
        
        # 风险等级提示
        risk_text = "高风险操作" if self.risk_level == RiskLevel.HIGH else \
                   "中风险操作" if self.risk_level == RiskLevel.MEDIUM else "低风险操作"
        risk_label = QLabel(risk_text)
        if self.risk_level == RiskLevel.HIGH:
            risk_label.setStyleSheet("color: #d32f2f; font-size: 16px; font-weight: bold;")
        elif self.risk_level == RiskLevel.MEDIUM:
            risk_label.setStyleSheet("color: #f57c00; font-size: 16px; font-weight: bold;")
        else:
            risk_label.setStyleSheet("color: #388e3c; font-size: 16px; font-weight: bold;")
        risk_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        
        # 规则内容
        rule_label = QLabel("📋 操作规则:")
        rule_text = QLabel(rule)
        rule_text.setStyleSheet("background-color: #e0e0e0; color: #333; padding: 10px; border-radius: 3px; font-family: monospace;")
        rule_text.setWordWrap(True)
        
        # 风险描述
        desc_label = QLabel("📝 风险描述:")
        desc_text = QLabel(description)
        desc_text.setWordWrap(True)
        
        layout.addWidget(risk_label)
        layout.addWidget(rule_label)
        layout.addWidget(rule_text)
        layout.addWidget(desc_label)
        layout.addWidget(desc_text)
        
        # 警告信息
        if warnings:
            warnings_label = QLabel("⚠️ 警告:")
            layout.addWidget(warnings_label)
            for warning in warnings:
                warn_item = QLabel(f"  • {warning}")
                warn_item.setStyleSheet("color: #d32f2f;")
                layout.addWidget(warn_item)
        
        # 确认复选框
        self.confirm_checkbox = QCheckBox("我已确认风险，执意继续操作")
        layout.addWidget(self.confirm_checkbox)
        
        # 按钮
        btn_layout = QHBoxLayout()
        self.ok_btn = QPushButton("确认执行")
        self.cancel_btn = QPushButton("取消")
        self.ok_btn.clicked.connect(self.accept)
        self.cancel_btn.clicked.connect(self.reject)
        btn_layout.addWidget(self.ok_btn)
        btn_layout.addWidget(self.cancel_btn)
        layout.addLayout(btn_layout)
    
    def validate(self) -> bool:
        """验证确认"""
        if not self.confirm_checkbox.isChecked():
            QMessageBox.warning(self, "提示", "请勾选确认框")
            return False
        return True


class AddRuleDialog(QDialog):
    """简化版新增规则对话框"""
    
    def __init__(self, parent=None):
        super().__init__(parent)
        self._setup_ui()
    
    def _setup_ui(self):
        """设置 UI"""
        self.setWindowTitle("新增防火墙规则")
        self.setMinimumWidth(400)
        layout = QFormLayout(self)
        
        # 源 IP
        self.ip_input = QLineEdit()
        self.ip_input.setPlaceholderText("如：192.168.1.100（留空表示所有 IP）")
        
        # 端口
        self.port_input = QLineEdit()
        self.port_input.setPlaceholderText("如：3306、5432、6379")
        
        # 协议
        self.protocol_combo = QComboBox()
        self.protocol_combo.addItems(["tcp", "udp"])
        self.protocol_combo.setCurrentText("tcp")
        
        layout.addRow("源 IP（可选）:", self.ip_input)
        layout.addRow("端口:", self.port_input)
        layout.addRow("协议:", self.protocol_combo)
        
        # 按钮
        btn_layout = QHBoxLayout()
        self.ok_btn = QPushButton("确定")
        self.cancel_btn = QPushButton("取消")
        self.ok_btn.clicked.connect(self.accept)
        self.cancel_btn.clicked.connect(self.reject)
        btn_layout.addWidget(self.ok_btn)
        btn_layout.addWidget(self.cancel_btn)
        layout.addRow(btn_layout)
    
    def get_rule(self) -> str:
        """生成 firewalld 富规则"""
        ip = self.ip_input.text().strip()
        port = self.port_input.text().strip()
        protocol = self.protocol_combo.currentText()
        
        if ip:
            rule = f'rule family="ipv4" source address="{ip}" port port="{port}" protocol="{protocol}" accept'
        else:
            rule = f'rule family="ipv4" port port="{port}" protocol="{protocol}" accept'
        
        return rule
    
    def validate(self) -> bool:
        """验证输入"""
        port = self.port_input.text().strip()
        if not port:
            QMessageBox.warning(self, "提示", "请输入端口号")
            return False
        
        # 验证端口格式
        try:
            port_int = int(port)
            if port_int < 1 or port_int > 65535:
                raise ValueError()
        except ValueError:
            QMessageBox.warning(self, "提示", "端口号必须是 1-65535 的数字")
            return False
        
        return True


class EditRuleDialog(QDialog):
    """编辑规则对话框"""
    
    def __init__(self, analysis: RuleAnalysis, parent=None):
        super().__init__(parent)
        self.analysis = analysis
        self._setup_ui()
    
    def _setup_ui(self):
        """设置 UI"""
        self.setWindowTitle("编辑防火墙规则")
        self.setMinimumWidth(400)
        layout = QFormLayout(self)
        
        # 原始规则（只读显示）
        original_label = QLabel(self.analysis.original_rule)
        original_label.setStyleSheet("background-color: #e0e0e0; color: #666; padding: 5px; border-radius: 3px; font-family: monospace;")
        original_label.setWordWrap(True)
        layout.addRow("原规则:", original_label)
        
        # 源 IP
        self.ip_input = QLineEdit()
        self.ip_input.setText(self.analysis.source_ip or "")
        self.ip_input.setPlaceholderText("如：192.168.1.100（留空表示所有 IP）")
        
        # 端口
        self.port_input = QLineEdit()
        self.port_input.setText(self.analysis.port or "")
        self.port_input.setPlaceholderText("如：3306、5432、6379")
        
        # 协议
        self.protocol_combo = QComboBox()
        self.protocol_combo.addItems(["tcp", "udp"])
        protocol = self.analysis.protocol or "tcp"
        self.protocol_combo.setCurrentText(protocol)
        
        layout.addRow("源 IP（可选）:", self.ip_input)
        layout.addRow("端口:", self.port_input)
        layout.addRow("协议:", self.protocol_combo)
        
        # 按钮
        btn_layout = QHBoxLayout()
        self.ok_btn = QPushButton("确定修改")
        self.cancel_btn = QPushButton("取消")
        self.ok_btn.clicked.connect(self.accept)
        self.cancel_btn.clicked.connect(self.reject)
        btn_layout.addWidget(self.ok_btn)
        btn_layout.addWidget(self.cancel_btn)
        layout.addRow(btn_layout)
    
    def get_rule(self) -> str:
        """生成 firewalld 富规则"""
        ip = self.ip_input.text().strip()
        port = self.port_input.text().strip()
        protocol = self.protocol_combo.currentText()
        
        if ip:
            rule = f'rule family="ipv4" source address="{ip}" port port="{port}" protocol="{protocol}" accept'
        else:
            rule = f'rule family="ipv4" port port="{port}" protocol="{protocol}" accept'
        
        return rule
    
    def validate(self) -> bool:
        """验证输入"""
        port = self.port_input.text().strip()
        if not port:
            QMessageBox.warning(self, "提示", "请输入端口号")
            return False
        
        try:
            port_int = int(port)
            if port_int < 1 or port_int > 65535:
                raise ValueError()
        except ValueError:
            QMessageBox.warning(self, "提示", "端口号必须是 1-65535 的数字")
            return False
        
        return True


class MainWindow(QMainWindow):
    """主窗口"""
    
    def __init__(self):
        super().__init__()
        
        # 初始化管理器
        self.config_manager = ConfigManager()
        self.host_manager = HostManager()
        self.ai_client: Optional[AIAPIClient] = None
        self.current_host: Optional[Host] = None
        self.rules: List[RuleAnalysis] = []
        self.rule_cards: List[RuleCard] = []  # 规则卡片列表
        self.worker: Optional[WorkerThread] = None
        
        self._setup_ui()
        self._load_config()
        self._load_hosts()
        self._update_log("程序启动")
    
    def _setup_ui(self):
        """设置 UI"""
        self.setWindowTitle("AI 防火墙规则管理工具")
        self.setGeometry(100, 100, 1200, 800)
        
        # 中央组件
        central_widget = QWidget()
        self.setCentralWidget(central_widget)
        
        # 主布局
        main_layout = QHBoxLayout(central_widget)
        
        # 左侧：机器列表
        left_panel = self._create_left_panel()
        
        # 右侧：主区域
        right_panel = self._create_right_panel()
        
        # 分割器（3:7 比例）
        splitter = QSplitter(Qt.Orientation.Horizontal)
        splitter.addWidget(left_panel)
        splitter.addWidget(right_panel)
        splitter.setStretchFactor(0, 3)
        splitter.setStretchFactor(1, 7)
        
        main_layout.addWidget(splitter)
        
        # 状态栏
        self.statusBar().showMessage("就绪")
    
    def _create_left_panel(self) -> QWidget:
        """创建左侧面板"""
        panel = QWidget()
        layout = QVBoxLayout(panel)
        
        # AI 配置区域
        config_group = QGroupBox("AI 配置")
        config_layout = QFormLayout()
        
        self.base_url_input = QLineEdit()
        self.base_url_input.setPlaceholderText("https://api.openai.com/v1")
        self.api_key_input = QLineEdit()
        self.api_key_input.setEchoMode(QLineEdit.EchoMode.Password)
        self.api_key_input.setPlaceholderText("sk-...")
        self.model_input = QLineEdit()
        self.model_input.setText("gpt-3.5-turbo")
        self.timeout_input = QSpinBox()
        self.timeout_input.setRange(10, 300)
        self.timeout_input.setValue(60)
        self.timeout_input.setSuffix(" 秒")
        
        config_layout.addRow("Base URL:", self.base_url_input)
        config_layout.addRow("API Key:", self.api_key_input)
        config_layout.addRow("模型:", self.model_input)
        config_layout.addRow("超时:", self.timeout_input)
        
        self.save_config_btn = QPushButton("保存配置")
        self.save_config_btn.clicked.connect(self._save_config)
        config_layout.addRow(self.save_config_btn)
        
        config_group.setLayout(config_layout)
        layout.addWidget(config_group)
        
        # 机器列表区域
        host_group = QGroupBox("服务器列表")
        host_layout = QVBoxLayout()
        
        self.host_list = QListWidget()
        self.host_list.itemClicked.connect(self._on_host_clicked)
        host_layout.addWidget(self.host_list)
        
        # 机器管理按钮
        host_btn_layout = QHBoxLayout()
        self.add_host_btn = QPushButton("+")
        self.add_host_btn.setToolTip("新增主机")
        self.add_host_btn.clicked.connect(self._add_host)
        self.edit_host_btn = QPushButton("✎")
        self.edit_host_btn.setToolTip("编辑主机")
        self.edit_host_btn.clicked.connect(self._edit_host)
        self.delete_host_btn = QPushButton("−")
        self.delete_host_btn.setToolTip("删除主机")
        self.delete_host_btn.clicked.connect(self._delete_host)
        
        host_btn_layout.addWidget(self.add_host_btn)
        host_btn_layout.addWidget(self.edit_host_btn)
        host_btn_layout.addWidget(self.delete_host_btn)
        host_layout.addLayout(host_btn_layout)
        
        host_group.setLayout(host_layout)
        layout.addWidget(host_group)
        
        return panel
    
    def _create_right_panel(self) -> QWidget:
        """创建右侧面板"""
        panel = QWidget()
        layout = QVBoxLayout(panel)
        
        # 工具栏
        toolbar = QHBoxLayout()
        self.refresh_btn = QPushButton("🔄 刷新规则")
        self.refresh_btn.clicked.connect(self._refresh_rules)
        self.refresh_btn.setEnabled(False)
        toolbar.addWidget(self.refresh_btn)
        
        self.add_rule_btn = QPushButton("➕ 新增规则")
        self.add_rule_btn.clicked.connect(self._add_new_rule)
        self.add_rule_btn.setEnabled(False)
        toolbar.addWidget(self.add_rule_btn)
        
        self.edit_rule_btn = QPushButton("✏️ 编辑选中")
        self.edit_rule_btn.clicked.connect(self._edit_selected_rule)
        self.edit_rule_btn.setEnabled(False)
        toolbar.addWidget(self.edit_rule_btn)
        
        toolbar.addStretch()
        
        self.disable_selected_btn = QPushButton("⛔ 删除选中")
        self.disable_selected_btn.clicked.connect(self._disable_rule)
        self.disable_selected_btn.setEnabled(False)
        
        toolbar.addWidget(self.disable_selected_btn)
        layout.addLayout(toolbar)
        
        # 规则列表（可滚动区域）
        scroll_area = QScrollArea()
        scroll_area.setWidgetResizable(True)
        scroll_area.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAsNeeded)
        
        self.rules_container = QWidget()
        self.rules_container.setMinimumHeight(400)  # 最小高度，确保卡片能展开
        self.rules_layout = QVBoxLayout(self.rules_container)
        self.rules_layout.setAlignment(Qt.AlignmentFlag.AlignTop)
        self.rules_layout.addStretch()
        
        self.rules_scroll = scroll_area
        scroll_area.setWidget(self.rules_container)
        layout.addWidget(scroll_area)
        
        # 日志区域
        log_group = QGroupBox("操作日志")
        log_layout = QVBoxLayout()
        
        self.log_text = QTextEdit()
        self.log_text.setReadOnly(True)
        self.log_text.setMaximumHeight(150)
        log_layout.addWidget(self.log_text)
        
        self.clear_log_btn = QPushButton("清空日志")
        self.clear_log_btn.clicked.connect(self._clear_log)
        log_layout.addWidget(self.clear_log_btn)
        
        log_group.setLayout(log_layout)
        layout.addWidget(log_group)
        
        return panel
    
    def _load_config(self):
        """加载配置"""
        self.base_url_input.setText(self.config_manager.base_url)
        self.api_key_input.setText(self.config_manager.api_key)
        self.model_input.setText(self.config_manager.model)
        self.timeout_input.setValue(self.config_manager.timeout)
        
        if self.config_manager.is_configured():
            self._init_ai_client()
    
    def _save_config(self):
        """保存配置"""
        base_url = self.base_url_input.text().strip()
        api_key = self.api_key_input.text().strip()
        model = self.model_input.text().strip()
        timeout = self.timeout_input.value()
        
        if not base_url:
            QMessageBox.warning(self, "提示", "请输入 Base URL")
            return
        
        if not api_key:
            QMessageBox.warning(self, "提示", "请输入 API Key")
            return
        
        if self.config_manager.save_config(base_url, api_key, model, timeout):
            self._init_ai_client()
            self._update_log("AI 配置已保存")
            QMessageBox.information(self, "成功", "配置已保存")
        else:
            QMessageBox.warning(self, "错误", "保存配置失败")
    
    def _init_ai_client(self):
        """初始化 AI 客户端"""
        try:
            self.ai_client = AIAPIClient(
                base_url=self.config_manager.base_url,
                api_key=self.config_manager.api_key,
                model=self.config_manager.model,
                timeout=self.config_manager.timeout
            )
        except Exception as e:
            self._update_log(f"AI 客户端初始化失败: {e}")
    
    def _load_hosts(self):
        """加载主机列表"""
        self.host_list.clear()
        for host in self.host_manager.get_all():
            item_text = f"{host.name}\n{host.ip}:{host.port}"
            item = QListWidgetItem(item_text)
            item.setData(Qt.ItemDataRole.UserRole, host)
            self.host_list.addItem(item)
    
    def _on_host_clicked(self, item: QListWidgetItem):
        """主机点击事件"""
        self.current_host = item.data(Qt.ItemDataRole.UserRole)
        self.refresh_btn.setEnabled(True)
        self.add_rule_btn.setEnabled(True)
        self._update_log(f"选中主机: {self.current_host.name} ({self.current_host.ip})")
        # 自动获取规则
        self._refresh_rules()
    
    def _add_host(self):
        """新增主机"""
        dialog = HostEditDialog(parent=self)
        if dialog.exec() == QDialog.DialogCode.Accepted:
            if not dialog.validate():
                return
            
            data = dialog.get_host_data()
            host = Host.create(**data)
            if self.host_manager.add(host):
                self._load_hosts()
                self._update_log(f"新增主机: {host.name}")
    
    def _edit_host(self):
        """编辑主机"""
        current_item = self.host_list.currentItem()
        if not current_item:
            QMessageBox.warning(self, "提示", "请先选择要编辑的主机")
            return
        
        host = current_item.data(Qt.ItemDataRole.UserRole)
        dialog = HostEditDialog(host=host, parent=self)
        
        if dialog.exec() == QDialog.DialogCode.Accepted:
            if not dialog.validate():
                return
            
            data = dialog.get_host_data()
            host.name = data["name"]
            host.ip = data["ip"]
            host.port = data["port"]
            host.username = data["username"]
            host.password = data["password"]
            host.remark = data["remark"]
            
            if self.host_manager.update(host):
                self._load_hosts()
                self._update_log(f"更新主机: {host.name}")
    
    def _delete_host(self):
        """删除主机"""
        current_item = self.host_list.currentItem()
        if not current_item:
            QMessageBox.warning(self, "提示", "请先选择要删除的主机")
            return
        
        host = current_item.data(Qt.ItemDataRole.UserRole)
        
        reply = QMessageBox.question(
            self, "确认", f"确定删除主机 {host.name}?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No
        )
        
        if reply == QMessageBox.StandardButton.Yes:
            if self.host_manager.delete(host.id):
                self._load_hosts()
                self.current_host = None
                self.refresh_btn.setEnabled(False)
                self._clear_rules()
                self._update_log(f"删除主机: {host.name}")
    
    def _refresh_rules(self):
        """刷新规则"""
        if not self.current_host:
            return
        
        if not self.ai_client:
            QMessageBox.warning(self, "提示", "请先配置 AI API")
            return
        
        self._update_log(f"正在获取 {self.current_host.name} 的防火墙规则...")
        self._update_log(f"📝 执行命令: firewall-cmd --list-rich-rules --permanent")
        self.refresh_btn.setEnabled(False)
        
        # 检查是否有操作正在进行
        if self.worker and self.worker.isRunning():
            QMessageBox.warning(self, "提示", "有操作正在进行中，请等待完成")
            self.refresh_btn.setEnabled(True)
            return
        
        self.worker = WorkerThread(self._fetch_and_parse_rules)
        self.worker.finished.connect(self._on_rules_loaded)
        self.worker.start()
    
    def _fetch_and_parse_rules(self) -> List[RuleAnalysis]:
        """获取并解析规则"""
        # SSH 连接
        ssh = SSHClient(
            host=self.current_host.ip,
            port=self.current_host.port,
            username=self.current_host.username,
            password=self.current_host.password
        )
        
        success, message = ssh.connect()
        if not success:
            raise Exception(message)
        
        try:
            # 获取规则
            firewall = FirewallManager(ssh)
            success, rules, error = firewall.get_rich_rules()
            
            if not success:
                raise Exception(error or "获取规则失败")
            
            if not rules:
                self._update_log("该服务器没有配置防火墙规则")
                return []
            
            self._update_log(f"获取到 {len(rules)} 条防火墙规则，正在解析...")
            
            # 解析每条规则（本地解析）
            analyses = []
            for rule in rules:
                _, analysis = self.ai_client.parse_rule(rule)
                analyses.append(analysis)
            
            return analyses
            
        finally:
            ssh.disconnect()
    
    def _on_rules_loaded(self, success: bool, result):
        """规则加载完成"""
        self.refresh_btn.setEnabled(True)
        
        if success:
            self.rules = result
            self._display_rules()
            self._update_log(f"规则解析完成，共 {len(self.rules)} 条")
            
            # 开始 AI 评估
            if self.ai_client:
                self._update_log("正在 AI 评估风险...")
                self._start_ai_evaluation()
        else:
            QMessageBox.warning(self, "错误", f"获取规则失败: {result}")
            self._update_log(f"获取规则失败: {result}")
    
    def _start_ai_evaluation(self):
        """开始 AI 评估所有规则"""
        if not hasattr(self, 'rule_cards') or not self.rule_cards:
            return
        
        self._evaluation_index = 0  # 当前评估索引
        self._eval_next_rule()
    
    def _eval_next_rule(self):
        """评估下一条规则"""
        if self._evaluation_index >= len(self.rule_cards):
            self._update_log("所有规则 AI 评估完成")
            return
        
        card = self.rule_cards[self._evaluation_index]
        self._evaluation_index += 1
        
        # 设置评估中状态
        card.ai_evaluating = True
        card._update_risk_label()
        
        # 执行 AI 评估
        def do_evaluate():
            _, assessment = self.ai_client.assess_risk(card.analysis.original_rule, "分析")
            return assessment
        
        def on_complete(success, result):
            if success:
                # 更新评估结果
                card.analysis.risk_level = result.risk_level
                card.ai_analyzed = True
                card.ai_evaluating = False
                card._update_risk_label()
            else:
                card.ai_evaluating = False
                card._update_risk_label()
            
            # 评估下一条
            self._eval_next_rule()
        
        self.worker = WorkerThread(do_evaluate)
        self.worker.finished.connect(on_complete)
        self.worker.start()
    
    def _display_rules(self):
        """显示规则列表"""
        # 确保 rule_cards 已初始化
        if not hasattr(self, 'rule_cards'):
            self.rule_cards = []
        
        # 清空现有规则
        for i in reversed(range(self.rules_layout.count())):
            item = self.rules_layout.takeAt(i)
            if item and item.widget():
                item.widget().deleteLater()
        
        # 记录所有卡片
        self.rule_cards = []
        
        # 添加规则卡片
        for analysis in self.rules:
            try:
                card = RuleCard(analysis)
                card.expand_requested.connect(self._on_card_expanded)
                card.selection_changed.connect(self._on_card_selection_changed)
                self.rules_layout.addWidget(card)
                self.rule_cards.append(card)
            except Exception as e:
                self._update_log(f"❌ 创建卡片失败: {e}")
        
        self.rules_layout.addStretch()  # 添加 stretch 保持对齐
        self.disable_selected_btn.setEnabled(False)
    
    def _on_card_selection_changed(self, card: RuleCard, is_selected: bool):
        """卡片选择状态改变"""
        if not hasattr(self, 'rule_cards'):
            return
        
        # 统计选中数量
        selected_count = sum(1 for c in self.rule_cards if c.checkbox.isChecked())
        
        # 更新删除按钮
        self.disable_selected_btn.setEnabled(selected_count > 0)
        if selected_count > 0:
            self.disable_selected_btn.setText(f"⛔ 删除选中 ({selected_count})")
        else:
            self.disable_selected_btn.setText("⛔ 删除选中")
        
        # 更新编辑按钮（只能编辑1条）
        self.edit_rule_btn.setEnabled(selected_count == 1)
        if selected_count == 1:
            self.edit_rule_btn.setText("✏️ 编辑选中")
        else:
            self.edit_rule_btn.setText("✏️ 编辑选中")
    
    def _edit_selected_rule(self):
        """编辑选中的规则"""
        if not hasattr(self, 'rule_cards'):
            return
        
        if not self.ai_client:
            QMessageBox.warning(self, "提示", "请先配置 AI API")
            return
        
        if self.worker and self.worker.isRunning():
            QMessageBox.warning(self, "提示", "有操作正在进行中，请等待")
            return
        
        # 获取选中的卡片
        selected_cards = [c for c in self.rule_cards if c.checkbox.isChecked()]
        if not selected_cards:
            return
        
        card = selected_cards[0]
        
        dialog = EditRuleDialog(card.analysis, self)
        if dialog.exec() == QDialog.DialogCode.Accepted:
            new_rule = dialog.get_rule()
            
            # 确认操作
            _, assessment = self.ai_client.assess_risk(new_rule, "修改")
            
            confirm_dialog = RiskConfirmDialog(
                rule=f"原规则: {card.analysis.original_rule}\n新规则: {new_rule}",
                risk_level=assessment.risk_level,
                description=assessment.description,
                warnings=assessment.warnings,
                operation="修改"
            )
            
            if confirm_dialog.exec() == QDialog.DialogCode.Accepted:
                if confirm_dialog.validate():
                    # 先删除旧规则
                    self._update_log("正在修改规则...")
                    
                    # 记录修改命令
                    old_rule = card.analysis.original_rule
                    cmd1 = f"firewall-cmd --remove-rich-rule='{old_rule}' --permanent"
                    cmd2 = f"firewall-cmd --add-rich-rule='{new_rule}' --permanent"
                    cmd3 = "firewall-cmd --reload"
                    self._update_log(f"📝 执行命令:")
                    self._update_log(f"   1. {cmd1}")
                    self._update_log(f"   2. {cmd2}")
                    self._update_log(f"   3. {cmd3}")
                    
                    def do_modify():
                        from ssh_client import SSHClient, FirewallManager
                        ssh = SSHClient(
                            host=self.current_host.ip,
                            port=self.current_host.port,
                            username=self.current_host.username,
                            password=self.current_host.password
                        )
                        success, msg = ssh.connect()
                        if not success:
                            raise Exception(msg)
                        
                        try:
                            firewall = FirewallManager(ssh)
                            
                            # 删除旧规则
                            ok, err = firewall.remove_rich_rule(card.analysis.original_rule)
                            if not ok:
                                raise Exception(f"删除旧规则失败: {err}")
                            
                            # 添加新规则
                            ok, err = firewall.add_rich_rule(new_rule)
                            if not ok:
                                raise Exception(f"添加新规则失败: {err}")
                            
                            # reload
                            ok, err = firewall.reload()
                            if not ok:
                                raise Exception(f"reload 失败: {err}")
                            
                            return "规则修改成功"
                        finally:
                            ssh.disconnect()
                    
                    def on_result(success, result):
                        if success:
                            self._update_log(f"✅ {result}")
                            QMessageBox.information(self, "成功", result)
                            self._refresh_rules()
                        else:
                            self._update_log(f"❌ 修改失败: {result}")
                            QMessageBox.warning(self, "错误", f"修改失败: {result}")
                    
                    self.worker = WorkerThread(do_modify)
                    self.worker.finished.connect(on_result)
                    self.worker.start()
    
    def _on_card_expanded(self, card: RuleCard):
        """卡片展开时请求 AI 分析"""
        if not self.ai_client:
            self._update_log("⚠️ 请先配置 AI API")
            return
        
        # 如果已经在评估中或已评估，不重复触发
        if card.ai_evaluating or card.ai_analyzed:
            return
        
        # 检查是否有操作正在进行
        if self.worker and self.worker.isRunning():
            self._update_log("⚠️ 有操作正在进行中，请等待")
            return
        
        self._update_log(f"正在分析规则风险...")
        
        def do_analysis():
            _, assessment = self.ai_client.assess_risk(card.analysis.original_rule, "分析")
            return assessment
        
        def on_complete(success, result):
            if success:
                card.update_ai_result(result)
                self._update_log("风险分析完成")
        
        self.worker = WorkerThread(do_analysis)
        self.worker.finished.connect(on_complete)
        self.worker.start()
    
    def _clear_rules(self):
        """清空规则显示"""
        for i in reversed(range(self.rules_layout.count())):
            item = self.rules_layout.takeAt(i)
            if item and item.widget():
                item.widget().deleteLater()
        self.rules = []
    
    def _enable_rule(self):
        """启用规则"""
        if not self.ai_client:
            QMessageBox.warning(self, "提示", "请先配置 AI API")
            return
        
        if self.worker and self.worker.isRunning():
            QMessageBox.warning(self, "提示", "有操作正在进行中，请等待")
            return
        
        if not hasattr(self, 'selected_rule'):
            return
        
        rule = self.selected_rule.original_rule
        
        # 先评估风险
        self._update_log(f"正在评估启用规则风险...")
        _, assessment = self.ai_client.assess_risk(rule, "添加")
        
        # 显示确认对话框
        dialog = RiskConfirmDialog(
            rule=rule,
            risk_level=assessment.risk_level,
            description=assessment.description,
            warnings=assessment.warnings,
            operation="添加"
        )
        
        if dialog.exec() != QDialog.DialogCode.Accepted:
            return
        
        if not dialog.validate():
            return
        
        # 执行添加
        self._execute_rule_operation(rule, "add")
    
    def _add_new_rule(self):
        """新增规则"""
        if not self.ai_client:
            QMessageBox.warning(self, "提示", "请先配置 AI API")
            return
        
        if self.worker and self.worker.isRunning():
            QMessageBox.warning(self, "提示", "有操作正在进行中，请等待")
            return
        
        # 弹出简化输入对话框
        dialog = AddRuleDialog(self)
        
        if dialog.exec() != QDialog.DialogCode.Accepted:
            return
        
        if not dialog.validate():
            return
        
        rule = dialog.get_rule()
        
        # 先评估风险
        self._update_log(f"正在评估新增规则风险...")
        _, assessment = self.ai_client.assess_risk(rule, "添加")
        
        # 显示确认对话框
        confirm_dialog = RiskConfirmDialog(
            rule=rule,
            risk_level=assessment.risk_level,
            description=assessment.description,
            warnings=assessment.warnings,
            operation="添加"
        )
        
        if confirm_dialog.exec() != QDialog.DialogCode.Accepted:
            return
        
        if not confirm_dialog.validate():
            return
        
        # 执行添加
        self._execute_rule_operation(rule, "add")
    
    def _disable_rule(self):
        """批量停用选中的规则"""
        # 检查是否有操作正在进行
        if self.worker and self.worker.isRunning():
            QMessageBox.warning(self, "提示", "有操作正在进行中，请等待")
            return
        
        # 获取选中的规则
        selected_rules = [card.analysis for card in self.rule_cards if card.checkbox.isChecked()]
        
        if not selected_rules:
            return
        
        count = len(selected_rules)
        
        # 如果只选了一条，直接用原来的风险评估对话框
        if count == 1:
            rule = selected_rules[0].original_rule
            self._update_log(f"正在评估停用规则风险...")
            _, assessment = self.ai_client.assess_risk(rule, "删除")
            
            dialog = RiskConfirmDialog(
                rule=rule,
                risk_level=assessment.risk_level,
                description=assessment.description,
                warnings=assessment.warnings,
                operation="删除"
            )
            
            if dialog.exec() != QDialog.DialogCode.Accepted:
                return
            
            if not dialog.validate():
                return
            
            self._execute_rule_operation(rule, "remove")
        else:
            # 批量删除：先评估每条规则的风险
            self._update_log(f"正在评估 {count} 条规则的风险...")
            
            risk_summary = {"低": 0, "中": 0, "高": 0}
            rules_detail = []
            
            for rule_analysis in selected_rules:
                _, assessment = self.ai_client.assess_risk(rule_analysis.original_rule, "删除")
                risk_name = assessment.risk_level.name
                risk_summary[risk_name] = risk_summary.get(risk_name, 0) + 1
                rules_detail.append({
                    "rule": rule_analysis.original_rule[:80] + ("..." if len(rule_analysis.original_rule) > 80 else ""),
                    "risk": risk_name,
                    "desc": assessment.description[:50] + ("..." if len(assessment.description) > 50 else ""),
                    "warnings": assessment.warnings[:2] if assessment.warnings else []  # 只取前2条警告
                })
            
            # 构建详细的消息文本
            msg = f"确定要删除选中的 {count} 条规则吗？\n\n"
            msg += f"风险统计：🔴高风险 {risk_summary.get('HIGH', 0)} 条 | 🟡中风险 {risk_summary.get('MEDIUM', 0)} 条 | 🟢低风险 {risk_summary.get('LOW', 0)} 条\n\n"
            msg += "=" * 50 + "\n"
            
            for i, detail in enumerate(rules_detail, 1):
                risk_icon = {"HIGH": "🔴", "MEDIUM": "🟡", "LOW": "🟢"}.get(detail["risk"], "⚪")
                msg += f"{i}. {risk_icon} {detail['risk']}风险\n"
                msg += f"   规则: {detail['rule']}\n"
                msg += f"   说明: {detail['desc']}\n"
                if detail["warnings"]:
                    msg += f"   警告: {'; '.join(detail['warnings'][:2])}\n"
                msg += "\n"
            
            msg += "=" * 50
            
            reply = QMessageBox.question(
                self, "确认批量删除规则",
                msg,
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No
            )
            
            if reply != QMessageBox.StandardButton.Yes:
                return
            
            # 执行批量删除
            self._execute_batch_delete(selected_rules)
    
    def _execute_batch_delete(self, rules: List[RuleAnalysis]):
        """执行批量删除"""
        self._update_log(f"正在批量删除 {len(rules)} 条规则...")
        
        # 记录命令
        for i, rule in enumerate(rules, 1):
            cmd = f"firewall-cmd --remove-rich-rule='{rule.original_rule}' --permanent"
            self._update_log(f"📝 命令 {i}: {cmd}")
        
        def do_batch_delete():
            from ssh_client import SSHClient, FirewallManager
            ssh = SSHClient(
                host=self.current_host.ip,
                port=self.current_host.port,
                username=self.current_host.username,
                password=self.current_host.password
            )
            success, msg = ssh.connect()
            if not success:
                raise Exception(msg)
            
            try:
                firewall = FirewallManager(ssh)
                deleted = []
                failed = []
                
                for rule in rules:
                    ok, err = firewall.remove_rich_rule(rule.original_rule)
                    if ok:
                        deleted.append(rule.original_rule)
                    else:
                        failed.append((rule.original_rule, err))
                
                # reload
                ok, err = firewall.reload()
                if not ok:
                    raise Exception(f"删除成功但 reload 失败: {err}")
                
                if failed:
                    return f"删除完成：成功 {len(deleted)} 条，失败 {len(failed)} 条"
                return f"批量删除成功，共 {len(deleted)} 条规则"
            finally:
                ssh.disconnect()
        
        def on_result(success, result):
            if success:
                self._update_log(f"✅ {result}")
                QMessageBox.information(self, "成功", result)
                self._refresh_rules()
            else:
                self._update_log(f"❌ 删除失败: {result}")
                QMessageBox.warning(self, "错误", f"删除失败: {result}")
        
        self.worker = WorkerThread(do_batch_delete)
        self.worker.finished.connect(on_result)
        self.worker.start()
    
    def _execute_rule_operation(self, rule: str, operation: str):
        """执行规则操作"""
        op_name = "添加" if operation == "add" else "删除"
        self._update_log(f"正在执行{op_name}规则...")
        
        # 记录将执行的命令
        if operation == "add":
            cmd = f"firewall-cmd --add-rich-rule='{rule}' --permanent && firewall-cmd --reload"
        else:
            cmd = f"firewall-cmd --remove-rich-rule='{rule}' --permanent && firewall-cmd --reload"
        self._update_log(f"📝 执行命令: {cmd}")
        
        self.worker = WorkerThread(self._do_rule_operation, rule, operation)
        self.worker.finished.connect(self._on_operation_complete)
        self.worker.start()
    
    def _do_rule_operation(self, rule: str, operation: str) -> str:
        """执行规则操作（后台线程）"""
        ssh = SSHClient(
            host=self.current_host.ip,
            port=self.current_host.port,
            username=self.current_host.username,
            password=self.current_host.password
        )
        
        success, message = ssh.connect()
        if not success:
            raise Exception(message)
        
        try:
            firewall = FirewallManager(ssh)
            
            # 添加或删除规则
            if operation == "add":
                ok, err = firewall.add_rich_rule(rule)
            else:
                ok, err = firewall.remove_rich_rule(rule)
            
            if not ok:
                raise Exception(err or "操作失败")
            
            # reload
            ok, err = firewall.reload()
            if not ok:
                raise Exception(f"规则操作成功但 reload 失败: {err}")
            
            return "操作成功"
            
        finally:
            ssh.disconnect()
    
    def _on_operation_complete(self, success: bool, result):
        """操作完成"""
        if success:
            self._update_log(f"✅ {result}")
            logger.operation(
                "规则操作",
                self.current_host.name,
                result
            )
            QMessageBox.information(self, "成功", result)
            
            # 刷新规则列表
            self._refresh_rules()
        else:
            self._update_log(f"❌ 操作失败: {result}")
            logger.error(f"规则操作失败: {result}")
            QMessageBox.warning(self, "错误", f"操作失败: {result}")
    
    def _update_log(self, message: str):
        """更新日志"""
        timestamp = datetime.now().strftime("%H:%M:%S")
        self.log_text.append(f"[{timestamp}] {message}")
        logger.info(message)
        
        # 滚动到底部
        cursor = self.log_text.textCursor()
        cursor.movePosition(QTextCursor.MoveOperation.End)
        self.log_text.setTextCursor(cursor)
    
    def _clear_log(self):
        """清空日志"""
        self.log_text.clear()
    
    def closeEvent(self, event):
        """关闭事件"""
        self._update_log("程序退出")
        event.accept()


def main():
    """主函数"""
    app = QApplication(sys.argv)
    app.setApplicationName("AI 防火墙规则管理工具")
    
    window = MainWindow()
    window.show()
    
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
