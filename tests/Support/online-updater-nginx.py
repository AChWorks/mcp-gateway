"""Run the maintained deployment server block, not a duplicate route model."""
from pathlib import Path
import re
import sys

guide, temp, site, port = sys.argv[1:]
tmp = Path(temp)
source = Path(guide).read_text()
section = source.split("### 3. Configure Nginx and PHP-FPM", 1)[1]
block = re.search(r"```nginx\n(.*?)\n```", section, re.S).group(1)
for old, new in [
    ("listen 80;", f"listen 127.0.0.1:{port} ssl;\n    ssl_certificate {tmp}/cert.pem;\n    ssl_certificate_key {tmp}/key.pem;"),
    ("server_name gateway.example.com;", "server_name localhost;"),
    ("/srv/mcp-gateway/public", site + "/public"),
    ("include fastcgi_params;", f"include {tmp}/fastcgi-params;"),
    ("unix:/run/php/php8.5-fpm.sock", f"unix:{tmp}/fpm.sock"),
]:
    assert old in block, f"Deployment example changed: {old}"
    block = block.replace(old, new)

(tmp / "nginx.conf").write_text(f"""daemon off;
master_process off;
pid {tmp}/nginx.pid;
error_log {tmp}/nginx.log;
events {{ worker_connections 128; }}
http {{
    access_log off;
    client_body_temp_path {tmp}/nginx/client;
    proxy_temp_path {tmp}/nginx/proxy;
    fastcgi_temp_path {tmp}/nginx/fastcgi;
    uwsgi_temp_path {tmp}/nginx/uwsgi;
    scgi_temp_path {tmp}/nginx/scgi;
    include /etc/nginx/mime.types;
{block}
}}
""")
