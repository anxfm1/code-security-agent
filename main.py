#!/usr/bin/env python3
"""
AI驱动的代码安全审计系统
支持三种模式：CLI交互、文件扫描、Git集成
"""

import sys
import argparse
from pathlib import Path
from agents import SecurityAuditAgent
from scanners import LocalSecurityScanner
from sandbox import SecureSandbox
import json

class SecurityAuditCLI:
    def __init__(self):
        self.scanner = LocalSecurityScanner()
        self.sandbox = SecureSandbox()
        self.ai_agent = SecurityAuditAgent() if self._check_api_key() else None
    
    def _check_api_key(self):
        import os
        return bool(os.getenv("OPENAI_API_KEY"))
    
    def scan_file(self, file_path: str):
        """扫描单个文件"""
        path = Path(file_path)
        if not path.exists():
            print(f"❌ 文件不存在: {file_path}")
            return
        
        code = path.read_text(encoding='utf-8')
        language = 'python' if path.suffix == '.py' else \
                   'javascript' if path.suffix in ['.js', '.ts'] else 'unknown'
        
        print(f"\n🔍 扫描文件: {file_path}")
        print(f"📝 语言: {language}")
        print(f"📊 代码行数: {len(code.splitlines())}")
        
        # 1. 本地快速扫描
        print("\n" + "="*60)
        print("第一步：本地静态扫描")
        print("="*60)
        local_vulns = self.scanner.scan(code)
        
        if local_vulns:
            print(f"\n⚠️  发现 {len(local_vulns)} 个潜在问题:")
            for vuln in local_vulns:
                print(f"  [{vuln['severity'].upper()}] 第{vuln['line']}行: {vuln['type']}")
        else:
            print("✅ 本地扫描未发现问题")
        
        # 2. AI深度分析
        if self.ai_agent:
            print("\n" + "="*60)
            print("第二步：AI深度安全审计")
            print("="*60)
            
            result = self.ai_agent.audit(code, language)
            
            print(f"\n📋 审计结果:")
            print(f"  发现漏洞: {len(result['vulnerabilities'])} 个")
            print(f"  修复方案: {len(result['fixes'])} 个")
            print(f"  验证状态: {'✅ 通过' if result['verified'] else '⚠️ 需要人工审查'}")
            
            # 输出详细报告
            print("\n" + result['final_report'])
            
            # 保存报告
            report_file = path.with_suffix('.security_report.txt')
            report_file.write_text(result['final_report'], encoding='utf-8')
            print(f"\n📄 报告已保存到: {report_file}")
            
            # 3. 自动修复
            if result['fixes']:
                self._apply_fixes(code, result['fixes'], path)
        else:
            print("\n⚠️  未配置OpenAI API Key，跳过AI分析")
            print("请设置环境变量: export OPENAI_API_KEY='your-key'")
    
    def _apply_fixes(self, original_code: str, fixes: list, file_path: Path):
        """应用修复方案"""
        print("\n" + "="*60)
        print("第三步：应用安全修复")
        print("="*60)
        
        lines = original_code.split('\n')
        fixed_code = original_code
        
        for i, fix in enumerate(fixes):
            if 'original_code' in fix and 'fixed_code' in fix:
                fixed_code = fixed_code.replace(fix['original_code'], fix['fixed_code'])
        
        # 备份原文件
        backup_path = file_path.with_suffix('.bak')
        file_path.rename(backup_path)
        
        # 写入修复后代码
        file_path.write_text(fixed_code, encoding='utf-8')
        
        print(f"✅ 已应用 {len(fixes)} 个修复")
        print(f"📁 原文件备份: {backup_path}")
        
        # 沙箱测试
        print("\n🔒 沙箱安全测试...")
        test_result = self.sandbox.execute_code(fixed_code)
        
        if test_result['success']:
            print("✅ 修复后代码安全执行通过")
        else:
            print(f"⚠️  执行测试异常: {test_result.get('error', 'Unknown')}")
            print("建议人工审查修复结果")
    
    def interactive_mode(self):
        """交互模式"""
        print("\n🚀 AI代码安全审计系统 v1.0")
        print("="*60)
        
        while True:
            print("\n选项:")
            print("1. 粘贴代码进行审计")
            print("2. 扫描文件")
            print("3. 演示模式")
            print("4. 退出")
            
            choice = input("\n请选择 (1-4): ").strip()
            
            if choice == '1':
                print("\n请粘贴代码 (输入 'END' 结束):")
                lines = []
                while True:
                    line = input()
                    if line.strip() == 'END':
                        break
                    lines.append(line)
                
                code = '\n'.join(lines)
                lang = input("语言 (python/javascript): ").strip() or 'python'
                
                if self.ai_agent:
                    result = self.ai_agent.audit(code, lang)
                    print("\n" + result['final_report'])
                else:
                    vulns = self.scanner.scan(code)
                    self._print_vulnerabilities(vulns)
            
            elif choice == '2':
                file_path = input("文件路径: ").strip()
                self.scan_file(file_path)
            
            elif choice == '3':
                self.demo_mode()
            
            elif choice == '4':
                print("👋 再见！")
                break
    
    def demo_mode(self):
        """演示模式 - 展示系统能力"""
        demo_code = '''
# 不安全的代码示例
import sqlite3
import os
import pickle

DB_PASSWORD = "admin123"  # 硬编码密码

def login(username, password):
    # SQL注入漏洞
    conn = sqlite3.connect('users.db')
    query = f"SELECT * FROM users WHERE name='{username}' AND pwd='{password}'"
    return conn.execute(query).fetchone()

def execute_command(cmd):
    # 命令注入
    os.system("echo " + cmd)

def load_user_data(data):
    # 不安全的反序列化
    return pickle.loads(data)

def debug_eval(expression):
    # 危险的eval
    return eval(expression)
'''
        
        print("\n🔍 演示：扫描不安全代码示例")
        print("="*60)
        print("\n原始代码:")
        print(demo_code)
        
        print("\n开始审计...")
        if self.ai_agent:
            result = self.ai_agent.audit(demo_code, "python")
            print(result['final_report'])
        else:
            vulns = self.scanner.scan(demo_code)
            self._print_vulnerabilities(vulns)
    
    def _print_vulnerabilities(self, vulnerabilities):
        if not vulnerabilities:
            print("✅ 未发现安全问题")
            return
        
        print(f"\n⚠️  发现 {len(vulnerabilities)} 个安全问题:")
        for vuln in vulnerabilities:
            print(f"\n  [{vuln['severity'].upper()}] {vuln['type']}")
            print(f"  位置: 第{vuln['line']}行")
            print(f"  代码: {vuln.get('code_snippet', 'N/A')}")
            print(f"  说明: {vuln.get('description', 'N/A')}")

def main():
    parser = argparse.ArgumentParser(description='AI代码安全审计系统')
    parser.add_argument('--file', '-f', help='扫描指定文件')
    parser.add_argument('--demo', action='store_true', help='演示模式')
    parser.add_argument('--install-hook', help='安装Git Hook到指定仓库')
    parser.add_argument('--interactive', '-i', action='store_true', help='交互模式')
    
    args = parser.parse_args()
    
    cli = SecurityAuditCLI()
    
    if args.install_hook:
        from git_hook import GitSecurityHook
        hook = GitSecurityHook(args.install_hook)
        hook.install_hook()
    elif args.file:
        cli.scan_file(args.file)
    elif args.demo:
        cli.demo_mode()
    elif args.interactive or len(sys.argv) == 1:
        cli.interactive_mode()

if __name__ == "__main__":
    main()
