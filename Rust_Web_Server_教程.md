# 从零用 Rust 实现一个完整的 Web 服务器

> 本文档基于 `Echo` 项目（一个功能完整的 Rust Web 服务器），按功能模块拆分代码，详细讲解实现原理。

---

## 目录

1. [项目结构与依赖](#1-项目结构与依赖)
2. [站点配置结构体设计](#2-站点配置结构体设计)
3. [配置文件解析](#3-配置文件解析)
4. [站点配置加载](#4-站点配置加载)
5. [HTTP 请求解析](#5-http-请求解析)
6. [客户端连接处理](#6-客户端连接处理)
7. [请求路由与 URL 重写](#7-请求路由与-url-重写)
8. [静态文件服务](#8-静态文件服务)
9. [反向代理实现](#9-反向代理实现)
10. [PHP-CGI 多版本支持](#10-php-cgi-多版本支持)
11. [HTTPS/TLS 证书管理](#11-httpstls-证书管理)
12. [HTTP 服务器实现](#12-http-服务器实现)
13. [HTTPS 服务器实现](#13-https-服务器实现)
14. [主程序入口](#14-主程序入口)
15. [配置文件格式说明](#15-配置文件格式说明)
16. [总结与扩展](#16-总结与扩展)

---

## 1. 项目结构与依赖

### 项目目录结构

```
tempai/
├── Cargo.toml              # 项目配置与依赖
├── src/
│   └── main.rs             # 主程序源代码
├── sites/                  # 站点配置目录
│   ├── site1.conf          # 站点配置文件
│   └── ...
├── static/                 # 静态文件目录
│   ├── site1/
│   │   └── index.html      # 默认首页
│   └── ...
└── target/                 # 编译输出目录
```

### Cargo.toml 依赖说明

```toml
[package]
name = "Echo"
version = "0.1.0"
edition = "2024"
description = "A minimalist web server written in Rust and powered by AI."

[dependencies]
# TLS 加密 - 用于 HTTPS 协议支持
rustls = { version = "0.23", features = ["ring"] }

# 证书生成 - 自动生成自签名证书
rcgen = "0.12"

# PEM 文件解析 - 加载证书和私钥
rustls-pemfile = "1.0"

# TLS 公钥类型定义
rustls-pki-types = "1.0"

# HTTP 客户端 - 用于反向代理功能
ureq = { version = "2.9", features = ["tls"] }

# 正则表达式 - 用于 URL 重写功能
regex = "1.10"
```

### 标准库使用

```rust
use std::collections::HashMap;   // 域名映射表
use std::fs;                     // 文件系统操作
use std::io::{Read, Write};     // IO 读写
use std::net::TcpListener;       // TCP 监听
use std::path::Path;             // 路径处理
use std::sync::Arc;             // 原子引用计数（多线程共享数据）
use std::thread;                 // 多线程处理
```

---

## 2. 站点配置结构体设计

### SiteConfig 结构体

`SiteConfig` 是整个服务器的核心数据结构，保存每个站点的完整配置信息。

```rust
#[derive(Clone)]
struct SiteConfig {
    // 基础配置
    name: String,               // 站点名称
    host: String,               // 绑定主机地址
    port: u16,                  // HTTP 端口
    https_port: Option<u16>,    // HTTPS 端口（可选）
    static_dir: String,         // 静态文件目录
    index_file: String,         // 默认首页文件名
    domains: Vec<String>,       // 绑定的域名列表

    // SSL/TLS 证书配置（可选）
    cert_path: Option<String>,  // 证书文件路径
    key_path: Option<String>,   // 私钥文件路径

    // 反向代理配置（可选）
    proxy_pass: Option<String>, // 上游服务器地址

    // PHP 支持配置（可选）
    php_cgi_path: Option<String>,  // PHP-CGI 可执行文件路径

    // URL 重写规则（可选）
    rewrite_rules: Vec<(Arc<Regex>, String)>,  // 正则模式 + 替换目标
}
```

### Default 实现

为 `SiteConfig` 提供默认值：

```rust
impl Default for SiteConfig {
    fn default() -> Self {
        SiteConfig {
            name: "default".to_string(),
            host: "127.0.0.1".to_string(),
            port: 8080,
            https_port: None,
            static_dir: "./static".to_string(),
            index_file: "index.html".to_string(),
            domains: Vec::new(),
            cert_path: None,
            key_path: None,
            proxy_pass: None,
            php_cgi_path: None,
            rewrite_rules: Vec::new(),
        }
    }
}
```

**设计要点**：
- 使用 `Option<T>` 表示可选配置，`None` 表示未启用该功能
- `rewrite_rules` 使用 `Vec` 存储多条规则，支持正则表达式
- `Arc<Regex>` 用于多线程安全地共享正则表达式对象
- `derive(Clone)` 便于在线程间传递配置

---

## 3. 配置文件解析

### parse_config_file 函数

该函数将 `.conf` 配置文件解析为 `SiteConfig` 结构体。

```rust
fn parse_config_file(path: &Path) -> Option<SiteConfig> {
    // 读取文件内容
    let content = match fs::read_to_string(path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Failed to read config file {}: {}", path.display(), e);
            return None;
        }
    };

    let mut config = SiteConfig::default();

    // 逐行解析
    for line in content.lines() {
        let line = line.trim();

        // 跳过空行和注释
        if line.is_empty() || line.starts_with('#') {
            continue;
        }

        // 分割 key=value
        let parts: Vec<&str> = line.splitn(2, '=').collect();
        if parts.len() != 2 {
            continue;
        }

        let key = parts[0].trim().to_lowercase();
        let value = parts[1].trim();

        // 根据 key 分配到对应字段
        match key.as_str() {
            "name" => config.name = value.to_string(),
            "host" => config.host = value.to_string(),
            "port" => {
                if let Ok(port) = value.parse::<u16>() {
                    config.port = port;
                }
            }
            // ... 其他字段解析
            _ => {}
        }
    }

    Some(config)
}
```

### 特殊字段解析

#### 域名列表解析

```rust
"domains" => {
    config.domains = value
        .split(',')                    // 逗号分隔多个域名
        .map(|d| d.trim().to_lowercase())  // 清理空格并转小写
        .filter(|d| !d.is_empty())     // 过滤空字符串
        .collect();
}
```

#### URL 重写规则解析

```rust
"rewrite" => {
    if !value.is_empty() {
        // rewrite 规则格式: 正则模式=替换目标
        let parts: Vec<&str> = value.splitn(2, '=').collect();
        if parts.len() == 2 {
            let pattern = parts[0].trim();
            let replacement = parts[1].trim();

            // 编译正则表达式
            match Regex::new(pattern) {
                Ok(regex) => {
                    // 使用 Arc 包装以便多线程共享
                    config.rewrite_rules.push((Arc::new(regex), replacement.to_string()));
                }
                Err(e) => {
                    eprintln!("Invalid rewrite regex '{}': {}", pattern, e);
                }
            }
        }
    }
}
```

**设计要点**：
- `splitn(2, '=')` 确保只分割第一个等号（支持 URL 中的查询参数）
- 正则表达式在配置加载时编译一次，运行时直接使用
- 错误的正则表达式会打印警告但不中断启动

---

## 4. 站点配置加载

### load_site_configs 函数

从 `sites/` 目录加载所有 `.conf` 配置文件。

```rust
fn load_site_configs() -> Vec<SiteConfig> {
    let sites_dir = Path::new("sites");
    let mut configs = Vec::new();

    // 如果 sites 目录不存在，返回默认配置
    if !sites_dir.exists() {
        eprintln!("sites/ directory not found, creating default site");
        return vec![SiteConfig::default()];
    }

    // 遍历目录下所有 .conf 文件
    match fs::read_dir(sites_dir) {
        Ok(entries) => {
            for entry in entries.flatten() {
                let path = entry.path();
                // 只处理 .conf 后缀的文件
                if path.extension().map_or(false, |e| e == "conf") {
                    if let Some(config) = parse_config_file(&path) {
                        configs.push(config);
                    }
                }
            }
        }
        Err(e) => {
            eprintln!("Failed to read sites directory: {}", e);
            return vec![SiteConfig::default()];
        }
    }

    // 未找到任何配置时使用默认站点
    if configs.is_empty() {
        eprintln!("No site configs found, creating default site");
        configs.push(SiteConfig::default());
    }

    configs
}
```

### create_sample_configs 函数

首次启动时自动创建示例配置文件。

```rust
fn create_sample_configs() {
    let sites_dir = Path::new("sites");

    // 检查 sites 目录是否已有配置
    if !sites_dir.exists() {
        fs::create_dir_all(sites_dir).unwrap();
    } else {
        match fs::read_dir(sites_dir) {
            Ok(mut entries) => {
                if entries.next().is_some() {
                    return;  // 已有配置，跳过创建
                }
            }
            Err(_) => return,
        }
    }

    // 写入示例配置
    let site1_config = r#"# Site 1 Configuration
name=Site One
host=127.0.0.1
port=8080
https_port=8443
static_dir=./static/site1
index=index.html
domains=site1.local,www.site1.local
# ... 其他配置项
"#;
    fs::write("sites/site1.conf", site1_config).unwrap();
    println!("📝 Created sample site configs in sites/");
}
```

---

## 5. HTTP 请求解析

### parse_request 函数

将原始 HTTP 请求字符串解析为结构化数据。

```rust
fn parse_request(request: &str) -> (&str, &str, &str, &str, &str) {
    let lines: Vec<&str> = request.lines().collect();
    if lines.is_empty() {
        return ("", "", "", "", "");
    }

    // 解析请求行: GET /path HTTP/1.1
    let first_line = lines[0];
    let parts: Vec<&str> = first_line.split_whitespace().collect();

    let method = parts.get(0).copied().unwrap_or("");   // GET, POST, ...
    let path = parts.get(1).copied().unwrap_or("/");     // /index.html
    let version = parts.get(2).copied().unwrap_or("HTTP/1.1");

    // 解析 Host 头
    let mut host = "";
    for line in &lines[1..] {
        if line.to_lowercase().starts_with("host:") {
            if let Some(host_part) = line.splitn(2, ':').nth(1) {
                host = host_part.trim();
                break;
            }
        }
    }

    // 解析请求体（POST 数据）
    let body = request.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");

    // 返回元组: (method, path, version, host, body)
    (method, path, version, host, body)
}
```

**HTTP 请求格式**：
```
GET /index.html HTTP/1.1\r\n
Host: example.com\r\n
User-Agent: Mozilla/5.0\r\n
\r\n
[请求体]
```

**解析结果**：
| 字段 | 示例值 |
|------|--------|
| method | `GET` |
| path | `/index.html` |
| version | `HTTP/1.1` |
| host | `example.com` |
| body | `name=value` (POST) |

---

## 6. 客户端连接处理

### handle_client 函数

处理单个客户端连接，包括读取请求、路由分发、返回响应。

```rust
fn handle_client<R: Read + Write>(
    mut stream: R,                                    // 泛型读写流（支持普通 TCP 和 TLS）
    domain_map: Arc<HashMap<String, Arc<SiteConfig>>>, // 域名→配置映射
    default_config: Arc<SiteConfig>,                    // 默认站点配置
) {
    // 读取请求数据
    let mut buffer = [0; 4096];
    match stream.read(&mut buffer) {
        Ok(size) => {
            let request = String::from_utf8_lossy(&buffer[..size]);
            let (method, path, _, host, body) = parse_request(&request);

            // 根据 Host 头匹配站点配置
            let config = if !host.is_empty() {
                let host_without_port = strip_port_from_host(host).to_lowercase();
                domain_map.get(&host_without_port).cloned().unwrap_or_else(|| {
                    eprintln!("No domain match for '{}', using default", host);
                    Arc::clone(&default_config)
                })
            } else {
                Arc::clone(&default_config)
            };

            // 根据请求方法分发处理
            let response = match method {
                "GET" => handle_request(&method, &path, &body, &config),
                "POST" => handle_request(&method, &path, &body, &config),
                _ => build_response(405, "Method Not Allowed", "text/plain", b"405 Method Not Allowed"),
            };

            // 发送响应
            if let Err(e) = stream.write_all(&response) {
                eprintln!("Failed to send response: {}", e);
            }
        }
        Err(e) => {
            eprintln!("Failed to read from stream: {}", e);
        }
    }
}
```

### strip_port_from_host 辅助函数

从 Host 头中去除端口号。

```rust
fn strip_port_from_host(host: &str) -> &str {
    // 查找最后一个冒号
    if let Some(colon_idx) = host.rfind(':') {
        // 检查冒号后是否全为数字（即端口号）
        if host[colon_idx + 1..].chars().all(|c| c.is_ascii_digit()) {
            &host[..colon_idx]   // 返回不含端口的域名
        } else {
            host
        }
    } else {
        host
    }
}
```

**示例**：
- `site1.local:8080` → `site1.local`
- `site1.local` → `site1.local`

**设计要点**：
- 使用泛型 `R: Read + Write` 支持 TCP 和 TLS 两种流
- `Arc` 实现配置的多线程共享，零拷贝传递
- 基于 `Host` 头实现虚拟主机路由

---

## 7. 请求路由与 URL 重写

### apply_rewrite_rules 函数

应用 URL 重写规则，实现伪静态地址转换。

```rust
fn apply_rewrite_rules(path: &str, rules: &[(Arc<Regex>, String)]) -> String {
    let mut result = path.to_string();

    // 按配置顺序依次匹配，第一个匹配生效
    for (regex, replacement) in rules {
        if regex.is_match(&result) {
            // replace 只替换第一个匹配（整路径匹配）
            result = regex.replace(&result, replacement.as_str()).to_string();
            return result;  // 立即返回，不再检查后续规则
        }
    }

    result  // 无匹配则返回原路径
}
```

### handle_request 函数

统一请求路由入口，按优先级分发到不同处理器。

```rust
fn handle_request(method: &str, path: &str, body: &str, config: &SiteConfig) -> Vec<u8> {
    // 步骤 1: 应用 URL 重写规则
    let rewritten_path = if !config.rewrite_rules.is_empty() {
        apply_rewrite_rules(path, &config.rewrite_rules)
    } else {
        path.to_string()
    };

    // 步骤 2: 反向代理模式（优先级最高）
    if let Some(proxy_pass) = &config.proxy_pass {
        return handle_proxy_request(method, &rewritten_path, body, proxy_pass);
    }

    // 步骤 3: PHP 文件处理
    if rewritten_path.ends_with(".php") {
        if let Some(php_cgi) = &config.php_cgi_path {
            return handle_php_request(method, &rewritten_path, body, php_cgi, &config.static_dir);
        }
    }

    // 步骤 4: 静态文件服务
    let file_path = if rewritten_path == "/" {
        Path::new(&config.static_dir).join(&config.index_file)
    } else {
        Path::new(&config.static_dir).join(rewritten_path.strip_prefix('/').unwrap_or(&rewritten_path))
    };

    match fs::read(&file_path) {
        Ok(content) => {
            let content_type = get_content_type(&file_path.as_path());
            build_response(200, "OK", content_type, &content)
        }
        Err(_) => {
            build_response(404, "Not Found", "text/plain", b"404 Not Found")
        }
    }
}
```

**路由优先级**：
```
请求 → URL重写 → 代理? → PHP? → 静态文件 → 404
         ↓        ↓        ↓          ↓
       重写后  转发上游  执行PHP    返回文件
```

**URL 重写配置示例**：
```ini
# 将 /article/123 重写为 /article.php?id=123
rewrite=^/article/(\d+)$=/article.php?id=$1

# 将 /category/news 重写为 /category.php?name=news
rewrite=^/category/(\w+)$=/category.php?name=$1
```

---

## 8. 静态文件服务

### get_content_type 函数

根据文件扩展名返回 MIME 类型。

```rust
fn get_content_type(path: &Path) -> &str {
    match path.extension().and_then(|e| e.to_str()) {
        Some("html") => "text/html; charset=utf-8",
        Some("css") => "text/css",
        Some("js") => "application/javascript",
        Some("json") => "application/json",
        Some("png") => "image/png",
        Some("jpg") | Some("jpeg") => "image/jpeg",
        Some("gif") => "image/gif",
        Some("txt") => "text/plain",
        _ => "application/octet-stream",  // 默认二进制流
    }
}
```

### build_response 函数

构建 HTTP 响应报文。

```rust
fn build_response(status_code: u16, status_text: &str, content_type: &str, body: &[u8]) -> Vec<u8> {
    let content_length = body.len().to_string();

    // 响应头
    let headers = HashMap::from([
        ("Content-Type", content_type),
        ("Content-Length", &content_length),
        ("Server", "Rust-MultiSite-Server"),
        ("Connection", "close"),
    ]);

    // 状态行
    let mut response = format!("HTTP/1.1 {} {}\r\n", status_code, status_text).into_bytes();

    // 添加响应头
    for (key, value) in headers {
        response.extend_from_slice(format!("{}: {}\r\n", key, value).as_bytes());
    }

    // 空行分隔头部和响应体
    response.extend_from_slice(b"\r\n");

    // 响应体
    response.extend_from_slice(body);

    response
}
```

**HTTP 响应格式**：
```
HTTP/1.1 200 OK\r\n
Content-Type: text/html; charset=utf-8\r\n
Content-Length: 1234\r\n
Server: Rust-MultiSite-Server\r\n
Connection: close\r\n
\r\n
[响应体数据]
```

---

## 9. 反向代理实现

### handle_proxy_request 函数

将客户端请求转发到上游服务器，并返回其响应。

```rust
fn handle_proxy_request(method: &str, path: &str, body: &str, proxy_pass: &str) -> Vec<u8> {
    // 拼接完整的代理 URL
    let proxy_url = if proxy_pass.ends_with('/') {
        format!("{}{}", proxy_pass, path.strip_prefix('/').unwrap_or(path))
    } else {
        format!("{}{}", proxy_pass, path)
    };

    // 根据请求方法选择 HTTP 方法
    let request = match method {
        "POST" => ureq::post(&proxy_url).send_string(body),
        _ => ureq::get(&proxy_url).call(),
    };

    // 处理代理响应
    match request {
        Ok(response) => {
            let status_code = response.status();
            let status_text = match status_code {
                200 => "OK",
                404 => "Not Found",
                500 => "Internal Server Error",
                _ => "Unknown",
            };

            // 获取 Content-Type
            let content_type = response
                .header("Content-Type")
                .unwrap_or("application/octet-stream")
                .to_string();

            // 读取响应体
            match response.into_string() {
                Ok(body) => build_response(status_code, status_text, &content_type, body.as_bytes()),
                Err(e) => {
                    eprintln!("Failed to read proxy response: {}", e);
                    build_response(502, "Bad Gateway", "text/plain", b"502 Bad Gateway")
                }
            }
        }
        Err(e) => {
            eprintln!("Proxy request failed: {}", e);
            build_response(503, "Service Unavailable", "text/plain", b"503 Service Unavailable")
        }
    }
}
```

**代理工作流程**：
```
客户端 → Web服务器 → 上游服务器
  │          │           │
  │ 请求路径  │ 拼接完整URL │ 处理请求
  │←─────────│───────────│
  │  返回响应  │ 解析并转发 │ 生成响应
  ↓          ↓           ↓
客户端 ← Web服务器 ← 上游服务器
```

**配置示例**：
```ini
proxy_pass=http://localhost:3000/
```
- 访问 `http://your-server/api/users`
- 实际请求转发到 `http://localhost:3000/api/users`

**错误处理**：
| 状态码 | 含义 | 场景 |
|--------|------|------|
| 502 Bad Gateway | 网关错误 | 上游响应体读取失败 |
| 503 Service Unavailable | 服务不可用 | 上游服务器连接失败 |

---

## 10. PHP-CGI 多版本支持

### handle_php_request 函数

通过 CGI 协议调用 PHP 解释器执行 `.php` 文件。

```rust
fn handle_php_request(
    method: &str,         // 请求方法
    path: &str,           // 请求路径
    body: &str,           // 请求体
    php_cgi_path: &str,   // PHP-CGI 可执行文件路径
    static_dir: &str,     // 静态文件目录
) -> Vec<u8> {
    // 确定 PHP 脚本文件路径
    let script_path = Path::new(static_dir).join(path.strip_prefix('/').unwrap_or(path));

    // 检查文件是否存在
    if !script_path.exists() {
        return build_response(404, "Not Found", "text/plain", b"404 Not Found");
    }

    let script_path_str = script_path.to_string_lossy().to_string();

    // 分离查询字符串和脚本名称
    let (query_string, script_name) = if let Some(idx) = path.find('?') {
        (&path[idx + 1..], &path[..idx])
    } else {
        ("", path)
    };

    // 构建 CGI 命令
    let mut cmd = std::process::Command::new(php_cgi_path);

    // 设置 CGI 环境变量
    cmd.env("SCRIPT_FILENAME", &script_path_str);
    cmd.env("REQUEST_METHOD", method);
    cmd.env("QUERY_STRING", query_string);
    cmd.env("REQUEST_URI", path);
    cmd.env("DOCUMENT_ROOT", static_dir);
    cmd.env("SCRIPT_NAME", script_name);
    cmd.env("GATEWAY_INTERFACE", "CGI/1.1");
    cmd.env("SERVER_PROTOCOL", "HTTP/1.1");
    cmd.env("SERVER_SOFTWARE", "RustWebServer/1.0");

    // POST 请求设置 stdin
    if method == "POST" && !body.is_empty() {
        cmd.env("CONTENT_TYPE", "application/x-www-form-urlencoded");
        cmd.env("CONTENT_LENGTH", body.len().to_string());
        cmd.stdin(std::process::Stdio::piped());
    }

    // 执行 PHP-CGI
    match cmd.output() {
        Ok(output) => {
            if output.status.success() {
                // 解析 PHP 输出（HTTP 头部 + 响应体）
                let stdout = output.stdout;

                // 分离头部和响应体
                let parts = stdout
                    .splitn(2, |&b| b == b'\r' || b == b'\n')
                    .collect::<Vec<_>>();

                if parts.len() >= 2 && parts[0].is_empty() {
                    let body_start = parts[0].len() + parts[1].len();
                    let (headers, body) = stdout.split_at(body_start + 2);

                    // 解析 Content-Type
                    let header_str = String::from_utf8_lossy(headers);
                    let content_type = header_str
                        .lines()
                        .find(|l| l.to_lowercase().starts_with("content-type:"))
                        .map(|l| l.splitn(2, ':').nth(1).map(|s| s.trim()).unwrap_or("text/html"))
                        .unwrap_or("text/html");

                    // 解析状态码
                    let status_line = header_str
                        .lines()
                        .find(|l| l.starts_with("Status:"))
                        .map(|l| {
                            let parts: Vec<&str> = l.split_whitespace().collect();
                            if parts.len() >= 2 {
                                parts[1].parse::<u16>().unwrap_or(200)
                            } else {
                                200
                            }
                        })
                        .unwrap_or(200);

                    let status_text = match status_line {
                        200 => "OK",
                        404 => "Not Found",
                        500 => "Internal Server Error",
                        _ => "Unknown",
                    };

                    build_response(status_line, status_text, content_type, body)
                } else {
                    // 无头部格式，直接返回输出
                    build_response(200, "OK", "text/html", &stdout)
                }
            } else {
                eprintln!("PHP error: {}", String::from_utf8_lossy(&output.stderr));
                build_response(500, "Internal Server Error", "text/plain", b"500 Internal Server Error")
            }
        }
        Err(e) => {
            eprintln!("Failed to execute PHP-CGI: {}", e);
            build_response(503, "Service Unavailable", "text/plain", b"503 Service Unavailable")
        }
    }
}
```

### 多版本 PHP 支持

通过配置不同的 `php_cgi_path`，可为每个站点指定不同版本的 PHP：

```ini
# 站点 A - PHP 7.4
name=Site A
domains=php74.local
php_cgi_path=C:\php\php7.4\php-cgi.exe

# 站点 B - PHP 8.1
name=Site B
domains=php81.local
php_cgi_path=C:\php\php8.1\php-cgi.exe

# 站点 C - PHP 8.3
name=Site C
domains=php83.local
php_cgi_path=C:\php\php8.3\php-cgi.exe
```

### CGI 环境变量说明

| 变量 | 含义 | 示例 |
|------|------|------|
| `SCRIPT_FILENAME` | PHP 脚本完整路径 | `C:\sites\app\index.php` |
| `REQUEST_METHOD` | 请求方法 | `GET`, `POST` |
| `QUERY_STRING` | URL 查询字符串 | `id=123&name=test` |
| `REQUEST_URI` | 原始请求 URI | `/index.php?id=123` |
| `DOCUMENT_ROOT` | 站点根目录 | `./static/php` |
| `SCRIPT_NAME` | 脚本名称 | `/index.php` |
| `CONTENT_TYPE` | POST 内容类型 | `application/x-www-form-urlencoded` |
| `CONTENT_LENGTH` | POST 内容长度 | `42` |

---

## 11. HTTPS/TLS 证书管理

### load_or_generate_cert 函数

加载已有证书或自动生成自签名证书。

```rust
fn load_or_generate_cert(config: &SiteConfig) -> Option<ServerConfig> {
    let cert_path = config.cert_path.as_deref();
    let key_path = config.key_path.as_deref();

    // 优先加载用户指定的证书
    if let (Some(cert_path), Some(key_path)) = (cert_path, key_path) {
        match (fs::read(cert_path), fs::read(key_path)) {
            (Ok(cert_bytes), Ok(key_bytes)) => {
                // 解析 PEM 证书
                let cert = match rustls_pemfile::certs(&mut &*cert_bytes) {
                    Ok(mut certs) => certs.pop()?,
                    Err(e) => {
                        eprintln!("Failed to parse certificate: {}", e);
                        return None;
                    }
                };

                // 解析私钥（支持 PKCS8 和 RSA 格式）
                let key = match rustls_pemfile::pkcs8_private_keys(&mut &*key_bytes) {
                    Ok(mut keys) => keys.pop()?,
                    Err(_) => match rustls_pemfile::rsa_private_keys(&mut &*key_bytes) {
                        Ok(mut keys) => keys.pop()?,
                        Err(e) => {
                            eprintln!("Failed to parse private key: {}", e);
                            return None;
                        }
                    }
                };

                // 创建 TLS 配置
                let mut config = match ServerConfig::builder()
                    .with_client_cert_verifier(Arc::new(rustls::server::NoClientAuth))
                    .with_single_cert(
                        vec![CertificateDer::from(cert)],
                        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key)),
                    ) {
                    Ok(c) => c,
                    Err(e) => {
                        eprintln!("Failed to create TLS config: {}", e);
                        return None;
                    }
                };
                config.alpn_protocols = vec![b"http/1.1".to_vec()];
                return Some(config);
            }
            _ => {
                eprintln!("Failed to load certificate files, generating self-signed cert");
            }
        }
    }

    // 自动生成自签名证书
    let mut domains = config.domains.clone();
    if domains.is_empty() {
        domains.push(format!("{}", config.host));
    }

    let cert = match generate_simple_self_signed(domains.clone()) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Failed to generate self-signed cert: {}", e);
            return None;
        }
    };

    let cert_der = match cert.serialize_der() {
        Ok(d) => d,
        Err(e) => {
            eprintln!("Failed to serialize cert: {}", e);
            return None;
        }
    };
    let key_der = cert.serialize_private_key_der();

    // 创建 TLS 配置
    let mut config = match ServerConfig::builder()
        .with_client_cert_verifier(Arc::new(rustls::server::NoClientAuth))
        .with_single_cert(
            vec![CertificateDer::from(cert_der)],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der)),
        ) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Failed to create TLS config: {}", e);
            return None;
        }
    };
    config.alpn_protocols = vec![b"http/1.1".to_vec()];

    println!("✅ Generated self-signed certificate for domains: {}", domains.join(", "));
    Some(config)
}
```

### 证书配置方式

#### 方式一：自动生成自签名证书（推荐开发使用）

```ini
# 不配置 cert_path 和 key_path 即可
# 服务器启动时会自动为绑定域名生成自签名证书
```

#### 方式二：使用自定义证书（生产环境）

```ini
cert_path=./certs/your-domain.crt
key_path=./certs/your-domain.key
```

**证书格式支持**：
- 证书：PEM 格式
- 私钥：PKCS8 或 RSA 格式

---

## 12. HTTP 服务器实现

### start_http_server 函数

启动 HTTP 服务器，监听端口并分发请求。

```rust
fn start_http_server(port: u16, host: String, sites: Vec<SiteConfig>) {
    // 初始化站点静态目录
    for site in &sites {
        init_site_static(site);
    }

    // 构建域名映射表
    let mut domain_map: HashMap<String, Arc<SiteConfig>> = HashMap::new();
    let mut default_config: Option<Arc<SiteConfig>> = None;

    for site in &sites {
        let site_arc = Arc::new(site.clone());

        if site.domains.is_empty() {
            // 无域名绑定的站点设为默认站点
            if default_config.is_none() {
                default_config = Some(Arc::clone(&site_arc));
            }
        } else {
            // 有域名绑定的站点添加到映射表
            for domain in &site.domains {
                domain_map.insert(domain.clone(), Arc::clone(&site_arc));
            }
        }
    }

    // 兜底默认配置
    let default_config = default_config.unwrap_or_else(|| {
        Arc::new(SiteConfig::default())
    });

    // 创建监听器
    let addr = format!("{}:{}", host, port);
    let listener = match TcpListener::bind(&addr) {
        Ok(listener) => listener,
        Err(e) => {
            eprintln!("Failed to bind to {}: {}", addr, e);
            return;
        }
    };

    println!("\n=== HTTP Port {} ===", port);

    // 接受连接并分发到线程
    for stream in listener.incoming() {
        match stream {
            Ok(stream) => {
                let domain_map_clone = Arc::clone(&domain_map);
                let default_clone = Arc::clone(&default_config);

                // 每个连接在独立线程中处理
                thread::spawn(move || {
                    handle_client(stream, domain_map_clone, default_clone);
                });
            }
            Err(e) => {
                eprintln!("Failed to accept HTTP connection: {}", e);
            }
        }
    }
}
```

**多线程模型**：
```
主线程 ──> listener.incoming() ──> 接受连接
                                        │
                                        ↓
                              thread::spawn() 创建新线程
                                        │
                                        ↓
                              handle_client() 处理请求
```

### init_site_static 函数

初始化站点静态目录和默认首页。

```rust
fn init_site_static(config: &SiteConfig) {
    // 创建静态目录
    fs::create_dir_all(&config.static_dir).unwrap_or_else(|e| {
        eprintln!("Failed to create static directory {}: {}", config.static_dir, e);
    });

    let index_path = Path::new(&config.static_dir).join(&config.index_file);

    // 仅在首页不存在时创建默认页面
    if !index_path.exists() {
        // 生成美观的默认 HTML 页面
        let default_html = format!(r#"
<!DOCTYPE html>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <title>{}</title>
    <style>
        /* ... 样式 ... */
    </style>
</head>
<body>
    <div class="container">
        <h1>🚀 {}</h1>
        <p>欢迎访问 {} 站点！</p>
        <p>HTTP: <code>http://{}:{}</code></p>
        <div class="domains">
            <h4>绑定域名:</h4>
            <ul>
                {}
            </ul>
        </div>
    </div>
</body>
</html>
"#, config.name, /* ... 参数 ... */);

        fs::write(&index_path, default_html).unwrap_or_else(|e| {
            eprintln!("Failed to create index.html: {}", e);
        });
    }
}
```

---

## 13. HTTPS 服务器实现

### start_https_server 函数

启动 HTTPS 服务器，在 TLS 层上处理请求。

```rust
fn start_https_server(port: u16, host: String, sites: Vec<SiteConfig>) {
    // 初始化站点（同 HTTP）
    for site in &sites {
        init_site_static(site);
    }

    // 构建域名映射（同 HTTP）
    let mut domain_map: HashMap<String, Arc<SiteConfig>> = HashMap::new();
    let mut default_config: Option<Arc<SiteConfig>> = None;

    for site in &sites {
        let site_arc = Arc::new(site.clone());
        if site.domains.is_empty() {
            if default_config.is_none() {
                default_config = Some(Arc::clone(&site_arc));
            }
        } else {
            for domain in &site.domains {
                domain_map.insert(domain.clone(), Arc::clone(&site_arc));
            }
        }
    }

    let default_config = default_config.unwrap_or_else(|| {
        Arc::new(SiteConfig::default())
    });
    let domain_map = Arc::new(domain_map);

    // 加载或生成 TLS 配置
    let tls_config = match sites.first().and_then(|s| load_or_generate_cert(s)) {
        Some(config) => Arc::new(config),
        None => {
            eprintln!("Failed to create TLS config for HTTPS port {}", port);
            return;
        }
    };

    // 创建监听器
    let addr = format!("{}:{}", host, port);
    let listener = match TcpListener::bind(&addr) {
        Ok(listener) => listener,
        Err(e) => {
            eprintln!("Failed to bind to {}: {}", addr, e);
            return;
        }
    };

    println!("\n=== HTTPS Port {} ===", port);

    // 接受连接 → TLS 握手 → 处理请求
    for stream in listener.incoming() {
        match stream {
            Ok(mut stream) => {
                let domain_map_clone = Arc::clone(&domain_map);
                let default_clone = Arc::clone(&default_config);
                let tls_config_clone = Arc::clone(&tls_config);

                thread::spawn(move || {
                    // TLS 握手
                    let mut tls_conn = match ServerConnection::new(Arc::clone(&tls_config_clone)) {
                        Ok(conn) => conn,
                        Err(e) => {
                            eprintln!("Failed to create TLS connection: {}", e);
                            return;
                        }
                    };

                    // 将 TCP 流包装为 TLS 流
                    let mut tls_stream = rustls::Stream::new(&mut tls_conn, &mut stream);

                    // 使用相同的请求处理逻辑
                    handle_client(&mut tls_stream, domain_map_clone, default_clone);
                });
            }
            Err(e) => {
                eprintln!("Failed to accept HTTPS connection: {}", e);
            }
        }
    }
}
```

**HTTPS 连接流程**：
```
客户端 TCP 连接
      ↓
TLS 握手 (ServerConnection::new)
      ↓
rustls::Stream 包装
      ↓
handle_client 处理请求
```

**HTTP vs HTTPS 对比**：
| 方面 | HTTP | HTTPS |
|------|------|-------|
| 端口 | 8080 | 8443 |
| 连接 | 直接 TCP | TLS 加密 |
| 处理流 | `TcpStream` | `rustls::Stream` |
| 证书 | 不需要 | 自签名/自定义 |
| 线程处理 | 相同逻辑 | 相同逻辑 |

---

## 14. 主程序入口

### main 函数

程序入口，负责初始化并启动所有服务。

```rust
fn main() {
    // 初始化 rustls 加密提供者
    rustls::crypto::ring::default_provider().install_default().unwrap();

    // 创建示例配置（首次启动时）
    create_sample_configs();

    // 加载所有站点配置
    let site_configs = load_site_configs();

    println!("\n=== Loading {} site(s) ===", site_configs.len());

    // 按端口分组站点配置
    let mut http_port_groups: HashMap<(String, u16), Vec<SiteConfig>> = HashMap::new();
    let mut https_port_groups: HashMap<(String, u16), Vec<SiteConfig>> = HashMap::new();

    for config in &site_configs {
        // HTTP 端口分组
        http_port_groups
            .entry((config.host.clone(), config.port))
            .or_insert_with(Vec::new)
            .push(config.clone());

        // HTTPS 端口分组
        if let Some(https_port) = config.https_port {
            https_port_groups
                .entry((config.host.clone(), https_port))
                .or_insert_with(Vec::new)
                .push(config.clone());
        }
    }

    // 启动 HTTP 服务器线程
    let mut threads = Vec::new();

    for ((host, port), sites) in http_port_groups {
        threads.push(thread::spawn(move || {
            start_http_server(port, host, sites);
        }));
    }

    // 启动 HTTPS 服务器线程
    for ((host, port), sites) in https_port_groups {
        threads.push(thread::spawn(move || {
            start_https_server(port, host, sites);
        }));
    }

    // 等待所有服务器线程结束
    for thread in threads {
        if let Err(e) = thread.join() {
            eprintln!("Thread error: {:?}", e);
        }
    }
}
```

**启动流程图**：
```
main()
  │
  ├── 初始化 TLS 加密提供者
  │
  ├── 创建示例配置
  │
  ├── 加载站点配置
  │
  ├── 按端口分组
  │     ├── HTTP 端口组
  │     └── HTTPS 端口组
  │
  ├── 启动 HTTP 服务器线程
  │     └── start_http_server()
  │           ├── 初始化静态文件
  │           ├── 构建域名映射
  │           └── 监听端口接受连接
  │
  ├── 启动 HTTPS 服务器线程
  │     └── start_https_server()
  │           ├── 初始化静态文件
  │           ├── 加载/生成证书
  │           └── 监听端口接受连接
  │
  └── 等待所有线程结束
```

**多端口支持**：
```
端口 8080 (HTTP)
  ├── site1.local → Site One
  ├── site2.local → Site Two
  └── (default)   → Site Three

端口 8081 (HTTP)
  └── api.local   → Site Four

端口 8443 (HTTPS)
  ├── site1.local → Site One
  └── site2.local → Site Two

端口 8444 (HTTPS)
  └── api.local   → Site Four
```

---

## 15. 配置文件格式说明

### 完整配置示例

```ini
# ============================================
# Site 1 Configuration - 完整配置示例
# ============================================

# 基础配置
name=Site One                    # 站点名称（用于日志显示）
host=127.0.0.1                   # 绑定主机地址
port=8080                        # HTTP 端口
https_port=8443                  # HTTPS 端口（可选）
static_dir=./static/site1        # 静态文件目录
index=index.html                  # 默认首页文件名
domains=site1.local,www.site1.local  # 绑定域名（逗号分隔）

# SSL 证书配置（可选）
# 不配置则自动生成自签名证书
cert_path=./certs/site1.crt      # 证书文件路径
key_path=./certs/site1.key       # 私钥文件路径

# 反向代理配置（可选）
# 配置后所有请求转发到上游服务器
proxy_pass=http://localhost:3000/

# PHP-CGI 配置（可选）
# 配置后支持 PHP 文件执行
php_cgi_path=C:\php\php8.1\php-cgi.exe

# URL 重写规则（可选）
# 支持多条规则，按顺序匹配，第一个匹配生效
# 格式: rewrite=正则模式=替换目标
rewrite=^/article/(\d+)$=/article.php?id=$1
rewrite=^/category/(\w+)$=/category.php?name=$1
rewrite=^/tag/(\w+)$=/tag.php?name=$1
rewrite=^/page/(\d+)$=/page.php?id=$1
```

### 配置项速查表

| 配置项 | 类型 | 必填 | 说明 |
|--------|------|------|------|
| `name` | string | 是 | 站点名称 |
| `host` | string | 是 | 绑定地址 |
| `port` | u16 | 是 | HTTP 端口 |
| `https_port` | u16 | 否 | HTTPS 端口 |
| `static_dir` | string | 是 | 静态目录 |
| `index` | string | 是 | 默认首页 |
| `domains` | string | 否 | 绑定域名（逗号分隔） |
| `cert_path` | string | 否 | SSL 证书路径 |
| `key_path` | string | 否 | SSL 私钥路径 |
| `proxy_pass` | string | 否 | 代理上游地址 |
| `php_cgi_path` | string | 否 | PHP-CGI 路径 |
| `rewrite` | string | 否 | URL 重写规则（可多条） |

### 配置优先级

```
1. proxy_pass 存在 → 所有请求转发到上游
2. php_cgi_path + .php 文件 → 调用 PHP-CGI 执行
3. rewrite 规则 → URL 重写后继续匹配
4. 静态文件 → 返回本地文件
5. 404 Not Found
```

---

## 16. 总结与扩展

### 功能清单

| 功能 | 实现方式 | 相关函数 |
|------|---------|---------|
| 多线程 HTTP | `std::thread` | `start_http_server` |
| 多站点配置 | 目录遍历 `.conf` 文件 | `load_site_configs` |
| 域名绑定 | `Host` 头匹配 | `handle_client` |
| HTTPS/TLS | `rustls` | `start_https_server`, `load_or_generate_cert` |
| 自签名证书 | `rcgen` | `load_or_generate_cert` |
| 自定义证书 | `rustls-pemfile` | `load_or_generate_cert` |
| 反向代理 | `ureq` | `handle_proxy_request` |
| PHP 支持 | CGI 协议 | `handle_php_request` |
| URL 重写 | `regex` | `apply_rewrite_rules` |
| POST 请求 | 请求体解析 | `parse_request` |

### 扩展方向

1. **WebSocket 支持**
   - 使用 `tokio-tungstenite` 库
   - 在 `handle_client` 中检测升级请求

2. **缓存机制**
   - 使用 `moka` 或 `cached` 库
   - 静态文件内存缓存

3. **访问日志**
   - 使用 `tracing` 或 `env_logger`
   - 记录请求时间、状态码、来源 IP

4. **压缩支持**
   - `flate2` 实现 gzip 压缩
   - 根据 `Accept-Encoding` 自动压缩

5. **负载均衡**
   - 多上游服务器轮询
   - 健康检查与故障转移

6. **配置热加载**
   - 文件监听（`notify` crate）
   - 配置变更自动生效

### 编译与运行

```bash
# 开发模式
cargo run

# 发布模式
cargo build --release

# 运行发布版本
./target/release/Echo.exe
```

### 项目文件结构

```
tempai/
├── Cargo.toml              # 项目配置
├── Rust_Web_Server_教程.md  # 本文档
├── src/
│   └── main.rs             # 核心源码
├── sites/                   # 站点配置
│   └── site1.conf          # 示例配置
└── static/                  # 静态文件
    └── site1/
        └── index.html       # 默认页面
```

---

## 附录：代码模块索引

| 行号范围 | 模块 | 说明 |
|---------|------|------|
| 16-49 | 类型定义 | SiteConfig 结构体及 Default 实现 |
| 51-140 | 配置解析 | parse_config_file 函数 |
| 142-174 | 配置加载 | load_site_configs 函数 |
| 176-199 | 辅助函数 | strip_port_from_host, apply_rewrite_rules |
| 201-227 | 请求解析 | parse_request 函数 |
| 229-264 | 客户端处理 | handle_client 函数 |
| 266-337 | 请求路由 | handle_request, handle_proxy_request |
| 339-457 | 文件服务 | get_content_type, build_response |
| 459-584 | 静态初始化 | init_site_static 函数 |
| 586-664 | TLS 证书 | load_or_generate_cert 函数 |
| 666-758 | HTTP 服务器 | start_http_server 函数 |
| 760-871 | HTTPS 服务器 | start_https_server 函数 |
| 873-960 | 主入口 | create_sample_configs, main 函数 |

---

> 本文档基于 Echo Web 服务器项目源码编写，代码行数与实际文件对应。
> 版本：v0.1.0 | 最后更新：2026-07-28