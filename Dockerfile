# SPDX-FileCopyrightText: 2026 LibreCode coop and contributors
# SPDX-License-Identifier: AGPL-3.0-or-later
FROM composer:2.11.4@sha256:e9b7acaf51666397cca0df2e570b7e1bf01a3bb8154737244025b6e215baaa0e AS vendor
WORKDIR /app
COPY composer.json composer.lock ./
RUN composer install --no-dev --no-interaction --no-progress --prefer-dist --optimize-autoloader

FROM php:8.5.14-fpm-alpine3.24@sha256:b572e5f3b5aed06301919cdff705f1ce8e26a2f80cba4ae2533b9a81829cfdd0
RUN apk add --no-cache libstdc++ libsodium libcurl oniguruma \
  && apk add --no-cache --virtual .build-deps libsodium-dev curl-dev sqlite-dev oniguruma-dev \
  && docker-php-ext-install -j2 pdo_sqlite sodium curl mbstring \
  && apk del .build-deps
WORKDIR /app
COPY --from=vendor /app/vendor /app/vendor
COPY composer.json composer.lock LICENSE ./
COPY src/ src/
COPY public/ public/
COPY bin/user-access.php bin/user-access.php
RUN addgroup -S app -g 10001 && adduser -S -u 10001 -G app app \
  && mkdir -p /app/var \
  && chown -R app:app /app/var \
  && printf 'display_errors=Off\nlog_errors=On\nexpose_php=Off\nmemory_limit=128M\n' > /usr/local/etc/php/conf.d/99-app.ini \
  && sed -i 's/^user = www-data/user = app/;s/^group = www-data/group = app/' /usr/local/etc/php-fpm.d/www.conf
USER app
EXPOSE 9000
CMD ["php-fpm", "-F"]
