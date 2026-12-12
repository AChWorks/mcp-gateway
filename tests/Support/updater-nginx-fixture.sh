# Shared disposable Nginx/PHP-FPM launcher for manual and online QA.
# Caller owns tmp/site/root/tls_port and the two process IDs.
start_updater_nginx() {
  command -v nginx >/dev/null
  local fpm
  fpm="$(command -v "php-fpm$(php -r 'echo PHP_MAJOR_VERSION,".",PHP_MINOR_VERSION;')")"
  cat > "$tmp/fpm.conf" <<EOF
[global]
pid = $tmp/fpm.pid
error_log = $tmp/fpm-manager.log
daemonize = no
[qa]
listen = $tmp/fpm.sock
pm = static
pm.max_children = 2
clear_env = no
catch_workers_output = yes
php_admin_flag[log_errors] = on
php_admin_value[error_log] = ${UPDATER_QA_LOG:-$tmp/php.log}
php_admin_value[auto_prepend_file] = $tmp/runtime-receipt.php
php_admin_value[opcache.enable] = 1
php_admin_value[opcache.validate_timestamps] = 1
php_admin_value[opcache.revalidate_freq] = 30
php_admin_value[opcache.file_update_protection] = 0
EOF
  "$fpm" -F -y "$tmp/fpm.conf" >"$tmp/fpm-launch.log" 2>&1 &
  php_pid=$!
  mkdir "$tmp/nginx"
  # Debian's FastCGI include normalizes HTTP_HOST to $host (no port).
  # This isolated HTTPS listener uses an ephemeral non-default port;
  # preserve its normalized effective authority without changing host config.
  sed -E '/^[[:space:]]*fastcgi_param[[:space:]]+HTTP_HOST[[:space:]]/d' /etc/nginx/fastcgi_params > "$tmp/fastcgi-params"
  printf '%s\n' 'fastcgi_param HTTP_HOST $host:$server_port;' >> "$tmp/fastcgi-params"
  python3 "$root/tests/Support/online-updater-nginx.py" "$root/docs/DEPLOYMENT.md" "$tmp" "$site" "$tls_port"
  nginx -p "$tmp/nginx" -c "$tmp/nginx.conf" >"$tmp/tls.log" 2>&1 &
  tls_pid=$!
  echo "QA_NGINX_ROUTING=docs/DEPLOYMENT.md"
}
