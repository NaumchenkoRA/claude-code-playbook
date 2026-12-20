#!/usr/bin/env python3
"""PreToolUse-хук для Bash: страховка для прод-серверов.

Спрашивает подтверждение у пользователя, если команда:
  1) идёт на сервер (ssh / scp / rsync / _ssh.py / адрес из PROD_HOSTS) И содержит разрушительное действие;
  2) содержит секрет открытым текстом (пароль в sshpass -p, токен Telegram-бота).

Обычные команды пропускает молча. При любой собственной ошибке тоже пропускает,
чтобы сломанный хук не останавливал работу.

Подключение: .claude/settings.json → hooks.PreToolUse (matcher: Bash), пример — settings.example.json.
Чтобы добавить правило — допишите пару (регулярка, пояснение) в DESTRUCTIVE.
"""
import json
import re
import sys

# Впиши свои прод-серверы: IP или домены. Команда, где они встречаются, считается удалённой,
# даже если идёт не через ssh (например, psql -h, curl на API сервера).
PROD_HOSTS = [
    "example.com",
]

REMOTE = re.compile(
    r"(^|[\s;&|(`])(ssh|sshpass|scp|rsync)\s"
    r"|_ssh\.py"
    + "".join("|" + re.escape(h) for h in PROD_HOSTS)
)

DESTRUCTIVE = [
    (r"\brm\s+(?:-{1,2}[\w-]+\s+)*(?:-\w*[rR]\w*|--recursive)\b", "рекурсивное удаление (rm -r)"),
    (r"\bfind\b[^|;&\n]*\s-delete\b", "удаление через find -delete"),
    (r"\bdocker(?:[ -]compose)?\b[^|;&\n]*?\s(down|rm|rmi|stop|kill|prune)\b", "остановка или удаление контейнеров Docker"),
    (r"\b(DROP\s+(TABLE|DATABASE|SCHEMA|INDEX|VIEW)|TRUNCATE\s+\w|DELETE\s+FROM)\b", "удаление данных в базе (DROP / TRUNCATE / DELETE)"),
    (r"\bALTER\s+TABLE\b[^;\n]*\bDROP\b", "удаление колонки или ограничения в базе"),
    (r"\b(shutdown|reboot|poweroff)\b", "выключение или перезагрузка сервера"),
    (r"\bsystemctl\s+(stop|disable|mask)\b", "остановка системной службы"),
    (r"\b(pkill|killall)\b|\bkill\s+-(9|KILL)\b", "принудительное завершение процессов"),
    (r"\b(mkfs\S*|fdisk|parted)\b|\bdd\s+[^|;&\n]*\bof=", "операции с дисками"),
    (r"\bcrontab\s+-r\b", "удаление всего crontab"),
    (r"\biptables\s+-F\b|\bufw\s+(disable|reset|delete)\b", "сброс правил файрвола"),
    (r"\bgit\s+(reset\s+--hard|clean\s+-\w*f)", "необратимый сброс git"),
    (r"\b(userdel|passwd|chpasswd)\b", "изменение пользователей или паролей"),
    (r"\bapt(?:-get)?\s+(remove|purge|autoremove)\b", "удаление пакетов"),
    (r"\btruncate\s+-s\b", "обнуление файла"),
]

SECRETS = [
    (r"\bsshpass\s+-p\s*\S", "пароль в sshpass -p"),
    (r"\bbot\d{6,}:[A-Za-z0-9_-]{30,}", "токен Telegram-бота"),
]


def ask(reason: str) -> None:
    print(json.dumps({
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "ask",
            "permissionDecisionReason": reason,
        }
    }, ensure_ascii=False))


def main() -> None:
    data = json.load(sys.stdin)
    if data.get("tool_name") != "Bash":
        return
    cmd = (data.get("tool_input") or {}).get("command") or ""
    if not cmd:
        return

    for pattern, label in SECRETS:
        if re.search(pattern, cmd):
            ask(f"В команде секрет открытым текстом: {label}. "
                "Не выбирайте «всегда разрешать» — команда вместе с секретом сохранится в настройках.")
            return

    if not REMOTE.search(cmd):
        return
    for pattern, label in DESTRUCTIVE:
        if re.search(pattern, cmd, re.IGNORECASE):
            ask(f"Команда на сервере: {label}. Проверьте её перед запуском.")
            return


if __name__ == "__main__":
    try:
        main()
    except Exception:
        pass
    sys.exit(0)
