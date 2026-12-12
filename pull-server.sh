#!/bin/bash
set -e

echo "=================================================="
echo "Mencadangkan data pelanggan & memperbarui server..."
echo "=================================================="

mkdir -p .data_backup_tmp
cp -f data/*.json .data_backup_tmp/ 2>/dev/null || true

if [ -d .git ]; then
    git checkout -- data/ 2>/dev/null || true
    git pull
fi

cp -f .data_backup_tmp/*.json data/ 2>/dev/null || true
rm -rf .data_backup_tmp

if command -v docker >/dev/null 2>&1; then
    docker compose up -d --build
fi

echo "Selesai! Semua data pelanggan tetap aman."
