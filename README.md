配置文件参数：
[code]
# 基础配置
name=Site Name
host=127.0.0.1
port=8080
https_port=8443
static_dir=./static
index=index.html
domains=example.com,www.example.com

# SSL证书（可选）
cert_path=./certs/site.crt
key_path=./certs/site.key

# 反向代理（可选）
proxy_pass=http://localhost:3000/

# PHP-CGI（可选）
php_cgi_path=C:\php\php8.1\php-cgi.exe

# URL重写规则（可选，多条规则按顺序匹配）
rewrite=^/article/(\d+)$=/article.php?id=$1
rewrite=^/category/(\w+)$=/category.php?name=$1
[/code]
