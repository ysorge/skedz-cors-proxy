FROM php:8.2-apache

# Enable Apache modules
RUN a2enmod rewrite headers

# Install PHP extensions
RUN apt-get update && apt-get install -y \
    libcurl4-openssl-dev \
    && docker-php-ext-install curl \
    && rm -rf /var/lib/apt/lists/*

# Copy application
COPY . /var/www/html/

# Set proper permissions
RUN chown -R www-data:www-data /var/www/html \
    && chmod -R 755 /var/www/html \
    && chmod -R 750 /var/www/html/src \
    && chmod 640 /var/www/html/.env \
    && mkdir -p /var/www/html/logs \
    && chown www-data:www-data /var/www/html/logs \
    && chmod 755 /var/www/html/logs

# Remove sensitive files from public directory
RUN rm -f /var/www/html/public/.env* /var/www/html/public/config*

# Configure Apache DocumentRoot
ENV APACHE_DOCUMENT_ROOT=/var/www/html/public
RUN sed -ri -e 's!/var/www/html!${APACHE_DOCUMENT_ROOT}!g' \
    /etc/apache2/sites-available/*.conf && \
    sed -ri -e 's!/var/www/!${APACHE_DOCUMENT_ROOT}!g' \
    /etc/apache2/apache2.conf /etc/apache2/conf-available/*.conf

# Disable Apache server signature and PHP version exposure
RUN echo "ServerTokens Prod" >> /etc/apache2/conf-available/security.conf \
    && echo "ServerSignature Off" >> /etc/apache2/conf-available/security.conf \
    && echo "expose_php = Off" >> /usr/local/etc/php/conf.d/security.ini

# Apache will run as www-data by default, no need to switch user here

WORKDIR /var/www/html

EXPOSE 80

CMD ["apache2-foreground"]
