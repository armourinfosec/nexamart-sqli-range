#!/bin/bash
# Runs once, on first start of the MySQL container (docker-entrypoint-initdb.d).
# Creates the training-state schema, the live store schema and the shop's least-privilege service account.
# Lab schemas and their per-lab accounts are created later by the academy's provisioner.
#
# This file is *sourced* by the image's entrypoint, so it must not change shell options (no `set -e/-u`).

docker_process_sql <<-EOSQL
	CREATE DATABASE IF NOT EXISTS nexamart_academy CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;
	CREATE DATABASE IF NOT EXISTS nexamart CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;
	CREATE USER IF NOT EXISTS 'storefront_svc'@'%' IDENTIFIED BY '${STOREFRONT_DB_PASSWORD}';
	GRANT SELECT, INSERT, UPDATE ON nexamart_academy.* TO 'storefront_svc'@'%';
	GRANT SELECT, INSERT, UPDATE, DELETE ON nexamart.* TO 'storefront_svc'@'%';
	FLUSH PRIVILEGES;
EOSQL
