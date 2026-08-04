use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::sync::Arc;
use std::thread;

use rustls::{ServerConfig, ServerConnection};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rcgen::generate_simple_self_signed;
use rustls_pemfile;
use ureq;
use regex::Regex;
use quinn::Endpoint as QuinnEndpoint;
use quinn::crypto::rustls::QuicServerConfig;

#[derive(Clone)]
struct SiteConfig {
    name: String,
    host: String,
    port: u16,
    https_port: Option<u16>,
    static_dir: String,
    index_file: String,
    domains: Vec<String>,
    cert_path: Option<String>,
    key_path: Option<String>,
    proxy_pass: Option<String>,
    php_cgi_path: Option<String>,
    rewrite_rules: Vec<(Arc<Regex>, String)>,
    http_version: String,
}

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
            http_version: "3.0".to_string(),
        }
    }
}

fn parse_config_file(path: &Path) -> Option<SiteConfig> {
    let content = match fs::read_to_string(path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Failed to read config file {}: {}", path.display(), e);
            return None;
        }
    };

    let mut config = SiteConfig::default();

    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }

        let parts: Vec<&str> = line.splitn(2, '=').collect();
        if parts.len() != 2 {
            continue;
        }

        let key = parts[0].trim().to_lowercase();
        let value = parts[1].trim();

        match key.as_str() {
            "name" => config.name = value.to_string(),
            "host" => config.host = value.to_string(),
            "port" => {
                if let Ok(port) = value.parse::<u16>() {
                    config.port = port;
                }
            }
            "https_port" => {
                if let Ok(port) = value.parse::<u16>() {
                    config.https_port = Some(port);
                }
            }
            "static_dir" => config.static_dir = value.to_string(),
            "index" => config.index_file = value.to_string(),
            "domains" => {
                config.domains = value
                    .split(',')
                    .map(|d| d.trim().to_lowercase())
                    .filter(|d| !d.is_empty())
                    .collect();
            }
            "cert_path" => {
                if !value.is_empty() {
                    config.cert_path = Some(value.to_string());
                }
            }
            "key_path" => {
                if !value.is_empty() {
                    config.key_path = Some(value.to_string());
                }
            }
            "proxy_pass" => {
                if !value.is_empty() {
                    config.proxy_pass = Some(value.to_string());
                }
            }
            "php_cgi_path" => {
                if !value.is_empty() {
                    config.php_cgi_path = Some(value.to_string());
                }
            }
            "rewrite" => {
                if !value.is_empty() {
                    let parts: Vec<&str> = value.splitn(2, '=').collect();
                    if parts.len() == 2 {
                        let pattern = parts[0].trim();
                        let replacement = parts[1].trim();
                        match Regex::new(pattern) {
                            Ok(regex) => {
                                config.rewrite_rules.push((Arc::new(regex), replacement.to_string()));
                            }
                            Err(e) => {
                                eprintln!("Invalid rewrite regex '{}': {}", pattern, e);
                            }
                        }
                    }
                }
            }
            "http_version" => {
                let v = value.trim().to_string();
                if ["1.0", "1.1", "2.0", "3.0"].contains(&v.as_str()) {
                    config.http_version = v;
                } else {
                    eprintln!("Invalid http_version '{}', using 3.0", value);
                }
            }
            _ => {}
        }
    }

    Some(config)
}

fn load_site_configs() -> Vec<SiteConfig> {
    let sites_dir = Path::new("sites");
    let mut configs = Vec::new();

    if !sites_dir.exists() {
        eprintln!("sites/ directory not found, creating default site");
        return vec![SiteConfig::default()];
    }

    match fs::read_dir(sites_dir) {
        Ok(entries) => {
            for entry in entries.flatten() {
                let path = entry.path();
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

    if configs.is_empty() {
        eprintln!("No site configs found, creating default site");
        configs.push(SiteConfig::default());
    }

    configs
}

fn strip_port_from_host(host: &str) -> &str {
    if let Some(colon_idx) = host.rfind(':') {
        if host[colon_idx + 1..].chars().all(|c| c.is_ascii_digit()) {
            &host[..colon_idx]
        } else {
            host
        }
    } else {
        host
    }
}

fn apply_rewrite_rules(path: &str, rules: &[(Arc<Regex>, String)]) -> String {
    let mut result = path.to_string();
    
    for (regex, replacement) in rules {
        if regex.is_match(&result) {
            result = regex.replace(&result, replacement.as_str()).to_string();
            return result;
        }
    }
    
    result
}

fn get_alpn_protocols(http_version: &str) -> Vec<Vec<u8>> {
    match http_version {
        "1.0" => vec![b"http/1.1".to_vec()],
        "1.1" => vec![b"http/1.1".to_vec()],
        "2.0" => vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        "3.0" => vec![b"h3".to_vec(), b"h2".to_vec(), b"http/1.1".to_vec()],
        _ => vec![b"http/1.1".to_vec()],
    }
}

fn response_version_line(http_version: &str) -> &'static str {
    match http_version {
        "1.0" => "HTTP/1.0",
        "2.0" => "HTTP/2",
        "3.0" => "HTTP/3",
        _ => "HTTP/1.1",
    }
}

fn parse_request(request: &str) -> (&str, &str, &str, &str, &str) {
    let lines: Vec<&str> = request.lines().collect();
    if lines.is_empty() {
        return ("", "", "", "", "");
    }

    let first_line = lines[0];
    let parts: Vec<&str> = first_line.split_whitespace().collect();

    let method = parts.get(0).copied().unwrap_or("");
    let path = parts.get(1).copied().unwrap_or("/");
    let version = parts.get(2).copied().unwrap_or("HTTP/1.1");

    let mut host = "";
    for line in &lines[1..] {
        if line.to_lowercase().starts_with("host:") {
            if let Some(host_part) = line.splitn(2, ':').nth(1) {
                host = host_part.trim();
                break;
            }
        }
    }

    let body = request.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");

    (method, path, version, host, body)
}

fn handle_client<R: Read + Write>(
    mut stream: R,
    domain_map: Arc<HashMap<String, Arc<SiteConfig>>>,
    default_config: Arc<SiteConfig>,
) {
    let mut buffer = [0; 4096];
    match stream.read(&mut buffer) {
        Ok(size) => {
            let request = String::from_utf8_lossy(&buffer[..size]);
            let (method, path, _, host, body) = parse_request(&request);

            let config = if !host.is_empty() {
                let host_without_port = strip_port_from_host(host).to_lowercase();
                domain_map.get(&host_without_port).cloned().unwrap_or_else(|| {
                    eprintln!("No domain match for '{}', using default", host);
                    Arc::clone(&default_config)
                })
            } else {
                Arc::clone(&default_config)
            };

            let response = match method {
                "GET" => handle_request(&method, &path, &body, &config),
                "POST" => handle_request(&method, &path, &body, &config),
                _ => build_response(&config.http_version, 405, "Method Not Allowed", "text/plain", b"405 Method Not Allowed"),
            };

            if let Err(e) = stream.write_all(&response) {
                eprintln!("Failed to send response: {}", e);
            }
        }
        Err(e) => {
            eprintln!("Failed to read from stream: {}", e);
        }
    }
}

fn handle_request(method: &str, path: &str, body: &str, config: &SiteConfig) -> Vec<u8> {
    let http_ver = &config.http_version;
    let rewritten_path = if !config.rewrite_rules.is_empty() {
        apply_rewrite_rules(path, &config.rewrite_rules)
    } else {
        path.to_string()
    };

    if let Some(proxy_pass) = &config.proxy_pass {
        return handle_proxy_request(method, &rewritten_path, body, proxy_pass, http_ver);
    }

    if rewritten_path.ends_with(".php") {
        if let Some(php_cgi) = &config.php_cgi_path {
            return handle_php_request(method, &rewritten_path, body, php_cgi, &config.static_dir, http_ver);
        }
    }

    let file_path = if rewritten_path == "/" {
        Path::new(&config.static_dir).join(&config.index_file)
    } else {
        Path::new(&config.static_dir).join(rewritten_path.strip_prefix('/').unwrap_or(&rewritten_path))
    };

    match fs::read(&file_path) {
        Ok(content) => {
            let content_type = get_content_type(&file_path.as_path());
            build_response(http_ver, 200, "OK", content_type, &content)
        }
        Err(_) => {
            build_response(http_ver, 404, "Not Found", "text/plain", b"404 Not Found")
        }
    }
}

fn handle_proxy_request(method: &str, path: &str, body: &str, proxy_pass: &str, http_version: &str) -> Vec<u8> {
    let proxy_url = if proxy_pass.ends_with('/') {
        format!("{}{}", proxy_pass, path.strip_prefix('/').unwrap_or(path))
    } else {
        format!("{}{}", proxy_pass, path)
    };

    let request = match method {
        "POST" => ureq::post(&proxy_url).send_string(body),
        _ => ureq::get(&proxy_url).call(),
    };

    match request {
        Ok(response) => {
            let status_code = response.status();
            let status_text = match status_code {
                200 => "OK",
                404 => "Not Found",
                500 => "Internal Server Error",
                _ => "Unknown",
            };

            let content_type = response.header("Content-Type").unwrap_or("application/octet-stream").to_string();
            
            match response.into_string() {
                Ok(body) => build_response(http_version, status_code, status_text, &content_type, body.as_bytes()),
                Err(e) => {
                    eprintln!("Failed to read proxy response: {}", e);
                    build_response(http_version, 502, "Bad Gateway", "text/plain", b"502 Bad Gateway")
                }
            }
        }
        Err(e) => {
            eprintln!("Proxy request failed: {}", e);
            build_response(http_version, 503, "Service Unavailable", "text/plain", b"503 Service Unavailable")
        }
    }
}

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
        _ => "application/octet-stream",
    }
}

fn handle_php_request(method: &str, path: &str, body: &str, php_cgi_path: &str, static_dir: &str, http_version: &str) -> Vec<u8> {
    let script_path = Path::new(static_dir).join(path.strip_prefix('/').unwrap_or(path));
    
    if !script_path.exists() {
        return build_response(http_version, 404, "Not Found", "text/plain", b"404 Not Found");
    }

    let script_path_str = script_path.to_string_lossy().to_string();
    let (query_string, script_name) = if let Some(idx) = path.find('?') {
        (&path[idx + 1..], &path[..idx])
    } else {
        ("", path)
    };

    let mut cmd = std::process::Command::new(php_cgi_path);
    
    cmd.env("SCRIPT_FILENAME", &script_path_str);
    cmd.env("REQUEST_METHOD", method);
    cmd.env("QUERY_STRING", query_string);
    cmd.env("REQUEST_URI", path);
    cmd.env("DOCUMENT_ROOT", static_dir);
    cmd.env("SCRIPT_NAME", script_name);
    cmd.env("GATEWAY_INTERFACE", "CGI/1.1");
    cmd.env("SERVER_PROTOCOL", "HTTP/1.1");
    cmd.env("SERVER_SOFTWARE", "RustWebServer/1.0");

    if method == "POST" && !body.is_empty() {
        cmd.env("CONTENT_TYPE", "application/x-www-form-urlencoded");
        cmd.env("CONTENT_LENGTH", body.len().to_string());
        cmd.stdin(std::process::Stdio::piped());
    }

    match cmd.output() {
        Ok(output) => {
            if output.status.success() {
                let stdout = output.stdout;
                let parts = stdout.splitn(2, |&b| b == b'\r' || b == b'\n').collect::<Vec<_>>();
                
                if parts.len() >= 2 && parts[0].is_empty() {
                    let body_start = parts[0].len() + parts[1].len();
                    let (headers, body) = stdout.split_at(body_start + 2);
                    
                    let header_str = String::from_utf8_lossy(headers);
                    let content_type = header_str
                        .lines()
                        .find(|l| l.to_lowercase().starts_with("content-type:"))
                        .map(|l| l.splitn(2, ':').nth(1).map(|s| s.trim()).unwrap_or("text/html"))
                        .unwrap_or("text/html");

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

                    build_response(http_version, status_line, status_text, content_type, body)
                } else {
                    build_response(http_version, 200, "OK", "text/html", &stdout)
                }
            } else {
                eprintln!("PHP error: {}", String::from_utf8_lossy(&output.stderr));
                build_response(http_version, 500, "Internal Server Error", "text/plain", b"500 Internal Server Error")
            }
        }
        Err(e) => {
            eprintln!("Failed to execute PHP-CGI: {}", e);
            build_response(http_version, 503, "Service Unavailable", "text/plain", b"503 Service Unavailable")
        }
    }
}

fn build_response(http_version: &str, status_code: u16, status_text: &str, content_type: &str, body: &[u8]) -> Vec<u8> {
    let content_length = body.len().to_string();
    let version_line = response_version_line(http_version);
    let headers = HashMap::from([
        ("Content-Type", content_type),
        ("Content-Length", &content_length),
        ("Server", "Rust-MultiSite-Server"),
        ("Connection", "close"),
    ]);

    let mut response = format!("{} {} {}\r\n", version_line, status_code, status_text).into_bytes();

    for (key, value) in headers {
        response.extend_from_slice(format!("{}: {}\r\n", key, value).as_bytes());
    }

    response.extend_from_slice(b"\r\n");
    response.extend_from_slice(body);

    response
}

fn init_site_static(config: &SiteConfig) {
    fs::create_dir_all(&config.static_dir).unwrap_or_else(|e| {
        eprintln!("Failed to create static directory {}: {}", config.static_dir, e);
    });

    let index_path = Path::new(&config.static_dir).join(&config.index_file);
    if !index_path.exists() {
        let https_info = if let Some(port) = config.https_port {
            format!("<p>HTTPS: <code>https://{}:{}</code></p>", config.host, port)
        } else {
            "".to_string()
        };

        let default_html = format!(r#"
<!DOCTYPE html>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>{}</title>
    <style>
        body {{
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Oxygen, Ubuntu, sans-serif;
            max-width: 800px;
            margin: 0 auto;
            padding: 40px 20px;
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            min-height: 100vh;
            color: white;
        }}
        .container {{
            background: rgba(255, 255, 255, 0.15);
            backdrop-filter: blur(10px);
            border-radius: 16px;
            padding: 40px;
            box-shadow: 0 8px 32px rgba(0, 0, 0, 0.2);
        }}
        h1 {{
            font-size: 2.5rem;
            margin-bottom: 20px;
            text-align: center;
        }}
        p {{
            font-size: 1.1rem;
            line-height: 1.8;
            opacity: 0.9;
        }}
        code {{
            background: rgba(0, 0, 0, 0.2);
            padding: 4px 8px;
            border-radius: 4px;
            font-family: 'Fira Code', monospace;
        }}
        .domains {{
            margin-top: 20px;
            padding: 15px;
            background: rgba(0, 0, 0, 0.1);
            border-radius: 8px;
        }}
        .domains h4 {{
            margin: 0 0 10px 0;
        }}
        .domain-list {{
            list-style: none;
            padding: 0;
            margin: 0;
        }}
        .domain-list li {{
            display: inline-block;
            background: rgba(255, 255, 255, 0.1);
            padding: 4px 12px;
            border-radius: 4px;
            margin: 4px;
        }}
        .https-badge {{
            display: inline-block;
            background: #28a745;
            color: white;
            padding: 2px 8px;
            border-radius: 4px;
            font-size: 0.8rem;
            margin-left: 8px;
        }}
    </style>
</head>
<body>
    <div class="container">
        <h1>🚀 {}<span class="https-badge">{}HTTPS</span></h1>
        <p>欢迎访问 {} 站点！</p>
        <p>HTTP: <code>http://{}:{}</code></p>
        {}
        <p>静态文件目录: <code>{}</code></p>
        <div class="domains">
            <h4>绑定域名:</h4>
            <ul class="domain-list">
                {}
            </ul>
        </div>
    </div>
</body>
</html>
"#,
            config.name,
            config.name,
            if config.https_port.is_some() { "" } else { "✕" },
            config.name,
            config.host,
            config.port,
            https_info,
            config.static_dir,
            if config.domains.is_empty() {
                "<li>无域名绑定（默认站点）</li>".to_string()
            } else {
                config.domains
                    .iter()
                    .map(|d| format!("<li>{}</li>", d))
                    .collect::<Vec<_>>()
                    .join("\n")
            }
        );

        fs::write(&index_path, default_html).unwrap_or_else(|e| {
            eprintln!("Failed to create index.html: {}", e);
        });
    }
}

fn load_or_generate_cert(site_cfg: &SiteConfig) -> Option<ServerConfig> {
    let cert_path = site_cfg.cert_path.as_deref();
    let key_path = site_cfg.key_path.as_deref();

    if let (Some(cert_path), Some(key_path)) = (cert_path, key_path) {
        match (fs::read(cert_path), fs::read(key_path)) {
            (Ok(cert_bytes), Ok(key_bytes)) => {
                let cert = match rustls_pemfile::certs(&mut &*cert_bytes) {
                    Ok(mut certs) => certs.pop()?,
                    Err(e) => {
                        eprintln!("Failed to parse certificate: {}", e);
                        return None;
                    }
                };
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
                
                let mut tls_server_config = match ServerConfig::builder()
                        .with_client_cert_verifier(Arc::new(rustls::server::NoClientAuth))
                        .with_single_cert(vec![CertificateDer::from(cert)], PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key))) {
                    Ok(c) => c,
                    Err(e) => {
                        eprintln!("Failed to create TLS config: {}", e);
                        return None;
                    }
                };
                tls_server_config.alpn_protocols = get_alpn_protocols(&site_cfg.http_version);
                return Some(tls_server_config);
            }
            _ => {
                eprintln!("Failed to load certificate files, generating self-signed cert");
            }
        }
    }

    let mut domains = site_cfg.domains.clone();
    if domains.is_empty() {
        domains.push(format!("{}", site_cfg.host));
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

    let mut tls_server_config = match ServerConfig::builder()
        .with_client_cert_verifier(Arc::new(rustls::server::NoClientAuth))
        .with_single_cert(vec![CertificateDer::from(cert_der)], PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der))) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Failed to create TLS config: {}", e);
            return None;
        }
    };
    tls_server_config.alpn_protocols = get_alpn_protocols(&site_cfg.http_version);

    println!("✅ Generated self-signed certificate for domains: {}", domains.join(", "));

    Some(tls_server_config)
}

fn start_http_server(port: u16, host: String, sites: Vec<SiteConfig>) {
    for site in &sites {
        init_site_static(site);
    }

    let mut domain_map: HashMap<String, Arc<SiteConfig>> = HashMap::new();
    let mut default_config: Option<Arc<SiteConfig>> = None;

    for site in &sites {
        let site_arc = Arc::new(site.clone());

        if site.domains.is_empty() {
            if default_config.is_none() {
                default_config = Some(Arc::clone(&site_arc));
            } else {
                eprintln!(
                    "Warning: Multiple sites without domains on HTTP port {} - only '{}' will be default",
                    port, site.name
                );
            }
        } else {
            for domain in &site.domains {
                if let Some(existing) = domain_map.insert(domain.clone(), Arc::clone(&site_arc)) {
                    eprintln!(
                        "Warning: Domain '{}' already mapped to '{}', overwriting with '{}'",
                        domain, existing.name, site.name
                    );
                }
            }
        }
    }

    let default_config = default_config.unwrap_or_else(|| {
        Arc::new(SiteConfig {
            name: "fallback".to_string(),
            host: host.clone(),
            port,
            https_port: None,
            static_dir: "./static".to_string(),
            index_file: "index.html".to_string(),
            domains: Vec::new(),
            cert_path: None,
            key_path: None,
            proxy_pass: None,
            php_cgi_path: None,
            rewrite_rules: Vec::new(),
            http_version: "3.0".to_string(),
        })
    });

    let domain_map = Arc::new(domain_map);

    let addr = format!("{}:{}", host, port);
    let listener = match TcpListener::bind(&addr) {
        Ok(listener) => listener,
        Err(e) => {
            eprintln!("Failed to bind to {}: {}", addr, e);
            return;
        }
    };

    println!("\n=== HTTP Port {} ===", port);
    for site in &sites {
        println!("  🚀 Site '{}' (HTTP/{})", site.name, site.http_version);
        if let Some(proxy) = &site.proxy_pass {
            println!("     📡 Proxy: {}", proxy);
        } else if let Some(php) = &site.php_cgi_path {
            println!("     🐘 PHP-CGI: {}", php);
            println!("     📁 Static: {}", site.static_dir);
        } else {
            println!("     📁 Static: {}", site.static_dir);
        }
        if !site.domains.is_empty() {
            println!("     🌐 Domains: {}", site.domains.join(", "));
        } else {
            println!("     🌐 Domains: (default)");
        }
    }

    for stream in listener.incoming() {
        match stream {
            Ok(stream) => {
                let domain_map_clone = Arc::clone(&domain_map);
                let default_clone = Arc::clone(&default_config);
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

fn start_https_server(port: u16, host: String, sites: Vec<SiteConfig>) {
    for site in &sites {
        init_site_static(site);
    }

    let mut domain_map: HashMap<String, Arc<SiteConfig>> = HashMap::new();
    let mut default_config: Option<Arc<SiteConfig>> = None;

    for site in &sites {
        let site_arc = Arc::new(site.clone());

        if site.domains.is_empty() {
            if default_config.is_none() {
                default_config = Some(Arc::clone(&site_arc));
            } else {
                eprintln!(
                    "Warning: Multiple sites without domains on HTTPS port {} - only '{}' will be default",
                    port, site.name
                );
            }
        } else {
            for domain in &site.domains {
                if let Some(existing) = domain_map.insert(domain.clone(), Arc::clone(&site_arc)) {
                    eprintln!(
                        "Warning: Domain '{}' already mapped to '{}', overwriting with '{}'",
                        domain, existing.name, site.name
                    );
                }
            }
        }
    }

    let default_config = default_config.unwrap_or_else(|| {
        Arc::new(SiteConfig {
            name: "fallback".to_string(),
            host: host.clone(),
            port: 8080,
            https_port: Some(port),
            static_dir: "./static".to_string(),
            index_file: "index.html".to_string(),
            domains: Vec::new(),
            cert_path: None,
            key_path: None,
            proxy_pass: None,
            php_cgi_path: None,
            rewrite_rules: Vec::new(),
            http_version: "3.0".to_string(),
        })
    });

    let domain_map = Arc::new(domain_map);

    let tls_config = match sites.first().and_then(|s| load_or_generate_cert(s)) {
        Some(config) => Arc::new(config),
        None => {
            eprintln!("Failed to create TLS config for HTTPS port {}", port);
            return;
        }
    };

    let addr = format!("{}:{}", host, port);
    let listener = match TcpListener::bind(&addr) {
        Ok(listener) => listener,
        Err(e) => {
            eprintln!("Failed to bind to {}: {}", addr, e);
            return;
        }
    };

    println!("\n=== HTTPS Port {} ===", port);
    for site in &sites {
        println!("  🚀 Site '{}' (HTTP/{})", site.name, site.http_version);
        if let Some(proxy) = &site.proxy_pass {
            println!("     📡 Proxy: {}", proxy);
        } else if let Some(php) = &site.php_cgi_path {
            println!("     🐘 PHP-CGI: {}", php);
            println!("     📁 Static: {}", site.static_dir);
        } else {
            println!("     📁 Static: {}", site.static_dir);
        }
        if !site.domains.is_empty() {
            println!("     🌐 Domains: {}", site.domains.join(", "));
        } else {
            println!("     🌐 Domains: (default)");
        }
    }

    for stream in listener.incoming() {
        match stream {
            Ok(mut stream) => {
                let domain_map_clone = Arc::clone(&domain_map);
                let default_clone = Arc::clone(&default_config);
                let tls_config_clone = Arc::clone(&tls_config);
                
                thread::spawn(move || {
                    let mut tls_conn = match ServerConnection::new(Arc::clone(&tls_config_clone)) {
                        Ok(conn) => conn,
                        Err(e) => {
                            eprintln!("Failed to create TLS connection: {}", e);
                            return;
                        }
                    };

                    let mut tls_stream = rustls::Stream::new(&mut tls_conn, &mut stream);
                    handle_client(&mut tls_stream, domain_map_clone, default_clone);
                });
            }
            Err(e) => {
                eprintln!("Failed to accept HTTPS connection: {}", e);
            }
        }
    }
}

fn start_http3_server(port: u16, host: String, sites: Vec<SiteConfig>) {
    for site in &sites {
        init_site_static(site);
    }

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
        Arc::new(SiteConfig {
            name: "fallback".to_string(),
            host: host.clone(),
            port,
            https_port: None,
            static_dir: "./static".to_string(),
            index_file: "index.html".to_string(),
            domains: Vec::new(),
            cert_path: None,
            key_path: None,
            proxy_pass: None,
            php_cgi_path: None,
            rewrite_rules: Vec::new(),
            http_version: "3.0".to_string(),
        })
    });

    let domain_map = Arc::new(domain_map);

    let tls_config = match sites.first().and_then(|s| load_or_generate_cert(s)) {
        Some(config) => config,
        None => {
            eprintln!("Failed to create TLS config for HTTP/3 port {}", port);
            return;
        }
    };

    let quic_tls_config = match QuicServerConfig::try_from(tls_config) {
        Ok(cfg) => cfg,
        Err(e) => {
            eprintln!("Failed to create QUIC TLS config: {}", e);
            return;
        }
    };
    let quic_server_config = quinn::ServerConfig::with_crypto(Arc::new(quic_tls_config));

    let addr = format!("{}:{}", host, port);
    let socket_addr: std::net::SocketAddr = match addr.parse() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("Invalid address for HTTP/3: {}", e);
            return;
        }
    };

    let endpoint = match QuinnEndpoint::server(quic_server_config, socket_addr) {
        Ok(ep) => ep,
        Err(e) => {
            eprintln!("Failed to bind QUIC endpoint to {}: {}", addr, e);
            return;
        }
    };

    println!("\n=== HTTP/3 (QUIC) Port {} ===", port);
    for site in &sites {
        println!("  🚀 Site '{}' (HTTP/{})", site.name, site.http_version);
        if let Some(proxy) = &site.proxy_pass {
            println!("     📡 Proxy: {}", proxy);
        } else if let Some(php) = &site.php_cgi_path {
            println!("     🐘 PHP-CGI: {}", php);
            println!("     📁 Static: {}", site.static_dir);
        } else {
            println!("     📁 Static: {}", site.static_dir);
        }
        if !site.domains.is_empty() {
            println!("     🌐 Domains: {}", site.domains.join(", "));
        } else {
            println!("     🌐 Domains: (default)");
        }
    }

    thread::spawn(move || {
        futures::executor::block_on(async move {
            while let Some(incoming) = endpoint.accept().await {
                let domain_map = Arc::clone(&domain_map);
                let default_config = Arc::clone(&default_config);

                thread::spawn(move || {
                    futures::executor::block_on(async move {
                        match incoming.await {
                            Ok(conn) => {
                                handle_quic_connection(conn, domain_map, default_config).await;
                            }
                            Err(e) => {
                                eprintln!("Failed to accept QUIC connection: {}", e);
                            }
                        }
                    });
                });
            }
        });
    });
}

async fn handle_quic_connection(
    conn: quinn::Connection,
    domain_map: Arc<HashMap<String, Arc<SiteConfig>>>,
    default_config: Arc<SiteConfig>,
) {
    loop {
        match conn.accept_bi().await {
            Ok((send, recv)) => {
                let domain_map = Arc::clone(&domain_map);
                let default_config = Arc::clone(&default_config);
                thread::spawn(move || {
                    futures::executor::block_on(async move {
                        handle_quic_stream(send, recv, domain_map, default_config).await;
                    });
                });
            }
            Err(quinn::ConnectionError::ApplicationClosed { .. }) => {
                break;
            }
            Err(e) => {
                eprintln!("QUIC stream error: {}", e);
                break;
            }
        }
    }
}

async fn handle_quic_stream(
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    domain_map: Arc<HashMap<String, Arc<SiteConfig>>>,
    default_config: Arc<SiteConfig>,
) {
    let mut buffer = Vec::new();
    let mut temp = [0u8; 4096];

    loop {
        match recv.read(&mut temp).await {
            Ok(Some(n)) => {
                buffer.extend_from_slice(&temp[..n]);
                if n < 4096 {
                    break;
                }
            }
            Ok(None) => break,
            Err(_) => return,
        }
    }

    let request = String::from_utf8_lossy(&buffer);
    let (method, path, _, host, body) = parse_request(&request);

    let config = if !host.is_empty() {
        let host_without_port = strip_port_from_host(host).to_lowercase();
        domain_map.get(&host_without_port).cloned().unwrap_or_else(|| {
            eprintln!("No domain match for '{}', using default", host);
            Arc::clone(&default_config)
        })
    } else {
        Arc::clone(&default_config)
    };

    let response = match method {
        "GET" => handle_request(&method, &path, &body, &config),
        "POST" => handle_request(&method, &path, &body, &config),
        _ => build_response(&config.http_version, 405, "Method Not Allowed", "text/plain", b"405 Method Not Allowed"),
    };

    let _ = send.write_all(&response).await;
    let _ = send.finish();
}

fn create_sample_configs() {
    let sites_dir = Path::new("sites");
    
    if !sites_dir.exists() {
        fs::create_dir_all(sites_dir).unwrap();
    } else {
        match fs::read_dir(sites_dir) {
            Ok(mut entries) => {
                if entries.next().is_some() {
                    return;
                }
            }
            Err(_) => return,
        }
    }

    let site1_config = r#"# Site 1 Configuration
name=Site One
host=127.0.0.1
port=8080
https_port=8443
static_dir=./static/site1
index=index.html
domains=site1.local,www.site1.local
# HTTP协议版本：1.0、1.1、2.0、3.0（默认3.0）
http_version=3.0
# SSL证书配置（可选，不配置则自动生成自签名证书）
# cert_path=./certs/site1.crt
# key_path=./certs/site1.key
# 反向代理配置（可选，配置后所有请求转发到上游服务器）
# proxy_pass=http://localhost:3000/
# PHP-CGI配置（可选，配置后支持PHP文件执行）
# php_cgi_path=C:\php\php8.1\php-cgi.exe
# URL重写规则（可选，支持正则表达式，按顺序匹配，第一个匹配生效）
# rewrite=^/article/(\d+)$=/article.php?id=$1
# rewrite=^/category/(\w+)$=/category.php?name=$1
# rewrite=^/tag/(\w+)$=/tag.php?name=$1
# rewrite=^/page/(\d+)$=/page.php?id=$1
"#;
    fs::write("sites/site1.conf", site1_config).unwrap();

    println!("📝 Created sample site configs in sites/");
}

fn main() {
    rustls::crypto::ring::default_provider().install_default().unwrap();
    
    create_sample_configs();

    let site_configs = load_site_configs();

    println!("\n=== Loading {} site(s) ===", site_configs.len());

    let mut http_port_groups: HashMap<(String, u16), Vec<SiteConfig>> = HashMap::new();
    let mut https_port_groups: HashMap<(String, u16), Vec<SiteConfig>> = HashMap::new();
    let mut http3_port_groups: HashMap<(String, u16), Vec<SiteConfig>> = HashMap::new();

    for config in &site_configs {
        http_port_groups
            .entry((config.host.clone(), config.port))
            .or_insert_with(Vec::new)
            .push(config.clone());

        if let Some(https_port) = config.https_port {
            https_port_groups
                .entry((config.host.clone(), https_port))
                .or_insert_with(Vec::new)
                .push(config.clone());

            if config.http_version == "3.0" {
                http3_port_groups
                    .entry((config.host.clone(), https_port))
                    .or_insert_with(Vec::new)
                    .push(config.clone());
            }
        }
    }

    let mut threads = Vec::new();

    for ((host, port), sites) in http_port_groups {
        threads.push(thread::spawn(move || {
            start_http_server(port, host, sites);
        }));
    }

    for ((host, port), sites) in https_port_groups {
        threads.push(thread::spawn(move || {
            start_https_server(port, host, sites);
        }));
    }

    for ((host, port), sites) in http3_port_groups {
        threads.push(thread::spawn(move || {
            start_http3_server(port, host, sites);
        }));
    }

    for thread in threads {
        if let Err(e) = thread.join() {
            eprintln!("Thread error: {:?}", e);
        }
    }
}
