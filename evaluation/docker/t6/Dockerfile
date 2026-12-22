# T6 (optional): Apache from the Ubuntu 22.04 distribution repositories, NOT upstream Apache.
#
# Purpose: measure the known back-port limitation. A distribution keeps the upstream version number
# (here 2.4.52) and back-ports security fixes into it, so a passive observer that only sees
# "Apache/2.4.52 (Ubuntu)" cannot tell which CVEs are really fixed. The NVD version ranges describe
# upstream releases. Whatever the benchmark reports for this container is therefore a "possible
# back-port false positive, unverified" until it is checked against the distribution's security
# tracker (https://ubuntu.com/security/cves). Nothing about the expected result is asserted here.
#
# The package version is whatever `apt-get install apache2` gives at build time; the image digest is
# recorded with the results. The container serves Ubuntu's default page on 127.0.0.1 only
# (see docker-compose.yml, profile "backport").
FROM ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
    && apt-get install -y --no-install-recommends apache2 \
    && rm -rf /var/lib/apt/lists/*

EXPOSE 80
CMD ["apache2ctl", "-D", "FOREGROUND"]
