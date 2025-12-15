"""
AI-IDA AutoAnalyzer - AI驱动的自动化IDA分析系统
基于AI协作报告实现的自动化EXE分析工具

功能：
- 智能文件预处理与识别
- AI决策策略生成
- IDA Pro自动化执行
- 结果智能整合
- 报告生成与输出
"""

import os
import json
import hashlib
from datetime import datetime
from typing import Dict, List, Optional
from dataclasses import dataclass, asdict

@dataclass
class FileAnalysisResult:
    """文件分析结果数据类"""
    file_path: str
    file_hash: str
    file_size: int
    analysis_time: str
    pe_info: Dict
    protection_detected: List[str]
    risk_level: str
    recommendations: List[str]

class AIIDAAnalyzer:
    """AI驱动的IDA自动化分析器"""
    
    def __init__(self, config_path: Optional[str] = None):
        """
        初始化分析器
        
        Args:
            config_path: 配置文件路径
        """
        self.config = self._load_config(config_path)
        self.analysis_history = []
        
    def _load_config(self, config_path: Optional[str]) -> Dict:
        """加载配置文件"""
        default_config = {
            "ida_path": "",
            "output_dir": "./output",
            "enable_ai_decision": True,
            "max_analysis_time": 3600,
            "enable_sandbox": True
        }
        
        if config_path and os.path.exists(config_path):
            with open(config_path, 'r', encoding='utf-8') as f:
                user_config = json.load(f)
                default_config.update(user_config)
                
        return default_config
    
    def analyze_exe(self, exe_path: str) -> FileAnalysisResult:
        """
        分析单个EXE文件
        
        Args:
            exe_path: EXE文件路径
            
        Returns:
            FileAnalysisResult: 分析结果
        """
        print(f"[*] 开始分析: {exe_path}")
        
        # Step 1: 文件预处理
        file_info = self._preprocess_file(exe_path)
        
        # Step 2: AI策略生成
        strategy = self._generate_analysis_strategy(file_info)
        
        # Step 3: 执行分析
        analysis_data = self._execute_analysis(exe_path, strategy)
        
        # Step 4: 结果整合
        result = self._integrate_results(file_info, analysis_data)
        
        # Step 5: 生成报告
        self._generate_report(result)
        
        return result
    
    def _preprocess_file(self, exe_path: str) -> Dict:
        """
        Step 1: 智能文件预处理与初步识别
        
        - PE文件结构解析
        - 加密/混淆检测
        - 保护机制识别
        """
        print("[Step 1] 文件预处理与识别...")
        
        file_info = {
            "path": exe_path,
            "size": os.path.getsize(exe_path) if os.path.exists(exe_path) else 0,
            "hash": self._calculate_hash(exe_path),
            "pe_info": {},
            "protections": []
        }
        
        # 尝试解析PE结构
        try:
            import pefile
            pe = pefile.PE(exe_path)
            file_info["pe_info"] = {
                "entry_point": hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint),
                "image_base": hex(pe.OPTIONAL_HEADER.ImageBase),
                "sections": [s.Name.decode().strip('\x00') for s in pe.sections],
                "imports": self._extract_imports(pe)
            }
            pe.close()
        except ImportError:
            print("[!] pefile库未安装，跳过PE解析")
        except Exception as e:
            print(f"[!] PE解析错误: {e}")
            
        # 检测保护机制
        file_info["protections"] = self._detect_protections(file_info)
        
        return file_info
    
    def _calculate_hash(self, file_path: str) -> str:
        """计算文件哈希"""
        if not os.path.exists(file_path):
            return ""
        
        sha256_hash = hashlib.sha256()
        with open(file_path, "rb") as f:
            for chunk in iter(lambda: f.read(4096), b""):
                sha256_hash.update(chunk)
        return sha256_hash.hexdigest()
    
    def _extract_imports(self, pe) -> List[str]:
        """提取导入表信息"""
        imports = []
        try:
            if hasattr(pe, 'DIRECTORY_ENTRY_IMPORT'):
                for entry in pe.DIRECTORY_ENTRY_IMPORT:
                    imports.append(entry.dll.decode())
        except:
            pass
        return imports
    
    def _detect_protections(self, file_info: Dict) -> List[str]:
        """检测保护机制"""
        protections = []
        
        # 基于特征的简单检测
        pe_info = file_info.get("pe_info", {})
        sections = pe_info.get("sections", [])
        
        # 常见加壳特征检测
        packer_signatures = {
            "UPX": ["UPX0", "UPX1", "UPX2"],
            "VMProtect": [".vmp0", ".vmp1"],
            "Themida": [".themida"],
            "ASPack": [".aspack"]
        }
        
        for packer, signatures in packer_signatures.items():
            if any(sig in sections for sig in signatures):
                protections.append(f"疑似{packer}加壳")
                
        return protections
    
    def _generate_analysis_strategy(self, file_info: Dict) -> Dict:
        """
        Step 2: AI决策与分析策略生成
        
        基于文件特征生成分析策略
        """
        print("[Step 2] AI策略生成...")
        
        strategy = {
            "use_debugger": False,
            "enable_decompiler": True,
            "plugins": ["auto_analysis"],
            "priority": "normal",
            "requires_unpack": False
        }
        
        # 根据检测到的保护机制调整策略
        protections = file_info.get("protections", [])
        
        if any("加壳" in p for p in protections):
            strategy["requires_unpack"] = True
            strategy["plugins"].append("unpacker")
            strategy["priority"] = "high"
            
        if self.config.get("enable_ai_decision"):
            # AI决策逻辑（可扩展为真实AI模型）
            strategy["ai_confidence"] = 0.85
            
        return strategy
    
    def _execute_analysis(self, exe_path: str, strategy: Dict) -> Dict:
        """
        Step 3: IDA Pro自动化执行
        
        调用IDA完成自动反汇编、符号识别、控制流分析
        """
        print("[Step 3] 执行IDA自动化分析...")
        
        analysis_data = {
            "functions": [],
            "strings": [],
            "api_calls": [],
            "control_flow": {},
            "status": "completed"
        }
        
        # IDA自动化脚本执行逻辑
        ida_path = self.config.get("ida_path")
        
        if ida_path and os.path.exists(ida_path):
            # 实际调用IDA Pro
            analysis_data = self._run_ida_analysis(exe_path, strategy)
        else:
            print("[!] IDA路径未配置，使用模拟分析")
            analysis_data = self._simulate_analysis(exe_path)
            
        return analysis_data
    
    def _run_ida_analysis(self, exe_path: str, strategy: Dict) -> Dict:
        """运行IDA分析"""
        # 这里实现IDA Python API调用
        # 实际使用时需要IDA Pro环境
        return {"status": "ida_analysis_required"}
    
    def _simulate_analysis(self, exe_path: str) -> Dict:
        """模拟分析（用于测试）"""
        return {
            "functions": ["main", "sub_401000", "sub_401100"],
            "strings": ["Hello World", "Error", "Success"],
            "api_calls": ["CreateFileA", "ReadFile", "WriteFile"],
            "control_flow": {"entry": "main", "calls": 15},
            "status": "simulated"
        }
    
    def _integrate_results(self, file_info: Dict, analysis_data: Dict) -> FileAnalysisResult:
        """
        Step 4: AI智能分析与结果提炼
        
        结构化处理分析结果
        """
        print("[Step 4] 结果整合...")
        
        # 风险评估
        risk_level = self._assess_risk(file_info, analysis_data)
        
        # 生成建议
        recommendations = self._generate_recommendations(file_info, analysis_data)
        
        result = FileAnalysisResult(
            file_path=file_info.get("path", ""),
            file_hash=file_info.get("hash", ""),
            file_size=file_info.get("size", 0),
            analysis_time=datetime.now().isoformat(),
            pe_info=file_info.get("pe_info", {}),
            protection_detected=file_info.get("protections", []),
            risk_level=risk_level,
            recommendations=recommendations
        )
        
        return result
    
    def _assess_risk(self, file_info: Dict, analysis_data: Dict) -> str:
        """风险评估"""
        risk_score = 0
        
        # 基于保护机制评估
        if file_info.get("protections"):
            risk_score += 30
            
        # 基于API调用评估
        dangerous_apis = ["VirtualAlloc", "CreateRemoteThread", "WriteProcessMemory"]
        api_calls = analysis_data.get("api_calls", [])
        
        for api in dangerous_apis:
            if api in api_calls:
                risk_score += 20
                
        if risk_score >= 70:
            return "高风险"
        elif risk_score >= 40:
            return "中等风险"
        else:
            return "低风险"
    
    def _generate_recommendations(self, file_info: Dict, analysis_data: Dict) -> List[str]:
        """生成分析建议"""
        recommendations = []
        
        if file_info.get("protections"):
            recommendations.append("建议先进行脱壳处理后再深入分析")
            
        if analysis_data.get("status") == "simulated":
            recommendations.append("建议配置IDA Pro路径以进行完整分析")
            
        recommendations.append("建议在沙箱环境中运行动态分析")
        
        return recommendations
    
    def _generate_report(self, result: FileAnalysisResult) -> str:
        """
        Step 5: 报告生成与输出
        
        生成结构化分析报告
        """
        print("[Step 5] 生成报告...")
        
        output_dir = self.config.get("output_dir", "./output")
        os.makedirs(output_dir, exist_ok=True)
        
        # 生成JSON报告
        report_path = os.path.join(output_dir, f"report_{result.file_hash[:8]}.json")
        
        with open(report_path, 'w', encoding='utf-8') as f:
            json.dump(asdict(result), f, ensure_ascii=False, indent=2)
            
        print(f"[+] 报告已保存: {report_path}")
        
        # 生成Markdown报告
        md_report = self._generate_markdown_report(result)
        md_path = os.path.join(output_dir, f"report_{result.file_hash[:8]}.md")
        
        with open(md_path, 'w', encoding='utf-8') as f:
            f.write(md_report)
            
        print(f"[+] Markdown报告已保存: {md_path}")
        
        return report_path
    
    def _generate_markdown_report(self, result: FileAnalysisResult) -> str:
        """生成Markdown格式报告"""
        report = f"""# AI-IDA 自动化分析报告

## 基本信息
- **文件路径**: {result.file_path}
- **文件哈希**: {result.file_hash}
- **文件大小**: {result.file_size} bytes
- **分析时间**: {result.analysis_time}

## 风险评估
- **风险等级**: {result.risk_level}

## 检测到的保护机制
{chr(10).join(['- ' + p for p in result.protection_detected]) if result.protection_detected else '- 无'}

## PE信息
```json
{json.dumps(result.pe_info, indent=2, ensure_ascii=False)}
```

## 建议
{chr(10).join(['- ' + r for r in result.recommendations])}

---
*报告由 AI-IDA AutoAnalyzer 自动生成*
"""
        return report


def main():
    """主函数"""
    print("=" * 50)
    print("AI-IDA AutoAnalyzer - AI驱动的自动化IDA分析系统")
    print("=" * 50)
    
    # 创建分析器实例
    analyzer = AIIDAAnalyzer()
    
    # 示例：分析文件
    import sys
    if len(sys.argv) > 1:
        exe_path = sys.argv[1]
        result = analyzer.analyze_exe(exe_path)
        print(f"\n[+] 分析完成！风险等级: {result.risk_level}")
    else:
        print("\n用法: python main.py <exe_file_path>")
        print("\n示例:")
        print("  python main.py sample.exe")


if __name__ == "__main__":
    main()
