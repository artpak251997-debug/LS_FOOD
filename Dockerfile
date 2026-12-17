FROM nginx:alpine
RUN apk add --no-cache apache2-utils
COPY index.html /usr/share/nginx/html/index.html
RUN printf 'server { listen 8080; location / { auth_basic "LS Food"; auth_basic_user_file /etc/nginx/ls.htpasswd; root /usr/share/nginx/html; index index.html; add_header Cache-Control "no-store" always; } }\n' > /etc/nginx/conf.d/default.conf
RUN printf '%s\n' '#!/bin/sh' 'set -eu' ': "${LS_USER:?Missing LS_USER}" "${LS_PASSWORD:?Missing LS_PASSWORD}"' 'printf "%s\n" "$LS_PASSWORD" | htpasswd -i -B -c /etc/nginx/ls.htpasswd "$LS_USER" >/dev/null' 'chmod 644 /etc/nginx/ls.htpasswd' > /docker-entrypoint.d/40-ls-auth.sh && chmod +x /docker-entrypoint.d/40-ls-auth.sh
EXPOSE 8080
