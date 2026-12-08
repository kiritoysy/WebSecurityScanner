
# WebSecurityScanner

基于Python开发的Web安全配置检测工具。

## 1. 项目介绍

本项目用于检查Web网站常见的HTTP安全配置，
帮助识别响应头及Cookie中可能存在的安全配置问题。

## 2. 项目功能

- HTTP响应头安全配置检测
- Cookie安全属性检测
- HTTP状态码获取
- 网站基础响应信息获取
- 检测结果输出

## 3. 技术栈

- Python
- Requests
- HTTP协议
- Git

## 4. 项目结构

WebSecurityScanner/  
├── main.py  
├── scanner/  
│   ├── headers.py  
│   └── cookies.py  
├── utils/  
└── reports/  

## 5. 运行方式

安装依赖：

pip install -r requirements.txt

运行：

python main.py

## 6. 后续优化

- 增加JSON检测报告
- 增加风险等级评估
- 优化Cookie解析逻辑
- 增加更多安全配置检测项
