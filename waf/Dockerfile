# ModSecurity v3 + OWASP Core Rule Set v4 on nginx, plus the lab's bypass rules.
FROM owasp/modsecurity-crs:nginx-alpine
USER root
# The upstream image refuses ports below 1024. The lab listens on 80/443 inside
# the container (allowed by the net.ipv4.ip_unprivileged_port_start sysctl in
# docker-compose.yml) so a gateway on the Docker network can use plain URLs.
RUN printf '#!/bin/sh\nexit 0\n' > /docker-entrypoint.d/01-check-low-port.sh \
 && mkdir -p /var/log/lab && chown nginx:nginx /var/log/lab
COPY --chmod=755 89-quayside-rules.sh /docker-entrypoint.d/89-quayside-rules.sh
USER nginx
