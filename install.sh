#!/bin/bash
# Сборка deb-пакета netmgr и его установка.
#
# Использование:
#   ./install.sh            собрать пакет и установить его
#   ./install.sh --build    только собрать пакет (без установки)
#   ./install.sh --remove   удалить пакет
set -euo pipefail

SRC_DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$SRC_DIR"

if [[ "${1:-}" == "--remove" ]]; then
    if ! dpkg -s netmgr >/dev/null 2>&1; then
        echo "Пакет netmgr не установлен"
        exit 0
    fi
    if [[ $EUID -ne 0 ]]; then
        echo "Удаление требует root (sudo ./install.sh --remove)" >&2
        exit 1
    fi
    apt-get remove -y netmgr
    echo "Пакет удалён. Конфигурация сохранена в /etc/netmgr и /var/lib/netmgr"
    exit 0
fi

if [[ $EUID -ne 0 ]]; then
    echo "Сборка и установка deb требуют root (sudo ./install.sh)" >&2
    exit 1
fi

for tool in dpkg-buildpackage dh go; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "Не найден $tool. Установите зависимости:" >&2
        echo "    apt-get install -y dpkg-dev debhelper golang-go" >&2
        exit 1
    fi
done

echo "Сборка deb-пакета..."
dpkg-buildpackage -us -uc -b

DEB=$(readlink -f "$(ls -t ../netmgr_*.deb | head -1)")
echo
echo "Пакет собран: $DEB"

if [[ "${1:-}" == "--build" ]]; then
    exit 0
fi

echo "Установка..."
apt-get install -y "$DEB"

echo
echo "netmgr установлен и запущен."
echo "Пароль администратора при первом запуске:"
echo "    journalctl -u netmgr | grep -A2 'ПАРОЛЬ'"
echo "Панель: https://<адрес-сервера>/   Смена пароля: netmgr passwd"
