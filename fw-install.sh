bash <<'INSTALL_FW'
fw_install_main() {
# Файрвол /opt/fw: геофильтр RU, блокировка сканеров, защита порта управления.
# Один блок и для новой установки, и для обновления существующей.
# Без диалога: FW_GEO_PORTS="443 8443" FW_PANEL_IP="203.0.113.10" FW_DEFAULT_ASN=да|нет FW_BLOCKLIST_SSH=да|нет
set -euo pipefail
umask 022
trap 'echo; echo "Установка прервана (Ctrl+C). Уже заменённые файлы остались, повторный запуск безопасен." >&2; exit 130' INT
unset PYTHONPATH PYTHONHOME PYTHONSTARTUP PYTHONUSERBASE PYTHONINSPECT  # дочерние python3 (ufw и др.) не подхватят чужие модули
FW_VERSION='1.11.1'

if [ "$(id -u)" -ne 0 ]; then
  echo 'Запусти блок от root.' >&2
  exit 1
fi
. /etc/os-release
case " ${ID:-} ${ID_LIKE:-} " in
  *" debian "*|*" ubuntu "*) ;;
  *) echo "Нужен Debian или Ubuntu (есть: ${PRETTY_NAME:-неизвестно})." >&2; exit 1 ;;
esac

echo "Nftables-Script, версия $FW_VERSION"
FW=/opt/fw
MENU=/usr/local/sbin/fw-menu
SERVICE=/etc/systemd/system/fw-update.service
TIMER=/etc/systemd/system/fw-update.timer
EARLY_SERVICE=/etc/systemd/system/fw-early.service
WD_SERVICE=/etc/systemd/system/fw-watchdog.service
WD_TIMER=/etc/systemd/system/fw-watchdog.timer
NFT_DROPIN=/etc/systemd/system/nftables.service.d/10-fw-restore.conf

if [ -f "$FW/fw.conf" ] && [ -x "$FW/update-fw.sh" ]; then
  mode=upgrade
else
  mode=install
  for path in "$FW" "$SERVICE" "$TIMER" "$MENU"; do
    if [ -e "$path" ] || [ -L "$path" ]; then
      printf 'Найден %s, но целой установки нет. Разберись с остатками и запусти блок снова.\n' "$path" >&2
      exit 1
    fi
  done
  if command -v nft >/dev/null && nft list table inet fw >/dev/null 2>&1; then
    echo 'Таблица inet fw уже существует, а /opt/fw нет. Установка остановлена.' >&2
    exit 1
  fi
fi

has_tty() { ( : </dev/tty ) 2>/dev/null; }
# ask ПЕРЕМЕННАЯ "вопрос" "значение по умолчанию"
ask() {
  local __name=$1 __prompt=$2 __default=$3 __answer=""
  if has_tty; then
    if [ -n "$__default" ]; then __prompt="$__prompt [$__default]"; fi
    read -r -p "$__prompt: " __answer </dev/tty || __answer=""
  fi
  printf -v "$__name" '%s' "${__answer:-$__default}"
}
valid_ports() {
  local port
  [ "$#" -gt 0 ] || return 1
  for port in "$@"; do
    [[ "$port" =~ ^[1-9][0-9]{0,4}$ ]] && (( port <= 65535 )) || return 1
  done
}

# Пакеты: если всё нужное уже стоит, apt не трогаем (на ноде без доступа к зеркалам он зависал на минуты).
missing=
for pkg in ca-certificates curl nftables python3 util-linux iproute2; do
  dpkg -s "$pkg" >/dev/null 2>&1 || missing="$missing $pkg"
done
if [ -z "$missing" ]; then
  echo 'Нужные пакеты уже стоят, apt не трогаю.'
else
  echo "Ставлю пакеты:$missing"
  apt-get -o Acquire::Retries=1 -o Acquire::http::Timeout=30 -o Acquire::https::Timeout=30 update </dev/null \
    || echo 'WARN: apt-get update не удался, ставлю из того, что есть в кэше' >&2
  DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends $missing </dev/null
fi
python3 -I -c 'import sys; sys.exit(sys.version_info < (3, 9))' || {
  echo 'Нужен Python 3.9 или новее.' >&2
  exit 1
}

stage=$(mktemp -d)
trap 'rm -rf -- "$stage"' EXIT

cat > "$stage/update-fw.sh" <<'FW_UPDATER_FILE'
#!/bin/bash
set -u
# Окружение меню не должно подмешивать чужие модули в python3 обновлялки.
unset PYTHONPATH PYTHONHOME PYTHONSTARTUP PYTHONUSERBASE PYTHONINSPECT
case "$#:${1:-}" in
  0:|1:--dry|1:--blocklist|1:--blocklist-cache|1:--watchdog) ;;
  *) echo "Неизвестный аргумент: $* (допустим один из: --dry, --blocklist, --blocklist-cache, --watchdog)" >&2; exit 2 ;;
esac
# Юникодные пробелы (неразрывный, узкий, ideographic и т. п.) в LAN_ALLOW, API_ALLOW и GEO_PORTS разделяют записи, как обычный пробел.
UNI_SPACES=($'\xc2\xa0' $'\xe1\x9a\x80' $'\xe2\x80\x80' $'\xe2\x80\x81' $'\xe2\x80\x82' $'\xe2\x80\x83' $'\xe2\x80\x84' $'\xe2\x80\x85' $'\xe2\x80\x86' $'\xe2\x80\x87' $'\xe2\x80\x88' $'\xe2\x80\x89' $'\xe2\x80\x8a' $'\xe2\x80\xaf' $'\xe2\x81\x9f' $'\xe3\x80\x80')
unispace() { local s=$1 sp; for sp in "${UNI_SPACES[@]}"; do s=${s//"$sp"/ }; done; printf '%s' "$s"; }
DIR=/opt/fw
CACHE=$DIR/fw.nft
SCAN_CACHE=$DIR/scanner-cache
DRY=0; [ "${1:-}" = "--dry" ] && DRY=1
BL_ONLY=0; [ "${1:-}" = "--blocklist" ] && BL_ONLY=1
# --blocklist-cache: загрузить сохранённый список blocklist.de в уже работающие правила, без сети (после восстановления из снимка).
BL_CACHE_ONLY=0; [ "${1:-}" = "--blocklist-cache" ] && { BL_ONLY=1; BL_CACHE_ONLY=1; }
PENDING=${FW_PENDING:-0}; [ "$PENDING" = 0 ] || [ "$PENDING" = 1 ] || exit 2
MODE=apply; [ "$DRY" = 1 ] && MODE=dry
ERRLOG=$DIR/errors.log
# note "WARN: …" или "ERR: …": в stderr и в журнал ошибок (fw-menu → 1 → 3 «Журнал ошибок»).
logline() { printf '%s %s %s\n' "$(date '+%F %T')" "$MODE" "$1" >> "$ERRLOG" 2>/dev/null || true; }
# Сторож (update-fw.sh --watchdog, раз в 5 минут от fw-watchdog.timer): если цепочку inet fw input кто-то снёс
# (nft flush ruleset и т.п.), возвращает правила из fw.nft. Молчит, пока идёт применение или обновление,
# и когда автообновление выключено вручную (или установка удалена).
if [ "${1:-}" = "--watchdog" ]; then
  MODE=watchdog
  # Есть ли в цепочке хоть одно правило: разбор обычного вывода, он не зависит от версии nft (-j отличается).
  wd_ok() { nft list chain inet fw input 2>/dev/null | awk 'NF && $1 != "table" && $1 != "chain" && $1 != "type" && $1 != "}" { found = 1 } END { exit !found }'; }
  wd_ok && exit 0
  systemctl is-enabled --quiet fw-update.timer 2>/dev/null || exit 0
  [ -s "$CACHE" ] || exit 0
  for state in "$DIR"/.rollback-*; do
    [ -d "$state" ] || continue
    [[ "${state##*/.rollback-}" =~ ^[0-9a-f]{32}$ ]] || continue   # посторонний каталог не должен отключать сторож навсегда
    exit 0
  done
  exec 9<"$DIR" || exit 0
  flock -n -x 9 || exit 0
  exec 8>"$DIR/.apply.lock" || exit 0
  flock -n -x 8 || exit 0
  wd_ok && exit 0
  [ -e "$ERRLOG" ] || ( umask 077; : > "$ERRLOG" ) 2>/dev/null
  if err=$(nft -f "$CACHE" 2>&1) && wd_ok; then
    rm -f "$DIR/.watchdog-error"
    msg="правила inet fw пропали, сторож вернул их из fw.nft"
    # Подсказка про Docker только если его цепочка в nat тоже пропала (после nft flush ruleset), а не при любом восстановлении.
    if systemctl is-active --quiet docker 2>/dev/null && ! nft list chain ip nat DOCKER >/dev/null 2>&1; then
      msg="$msg. Правила Docker тоже пропали: если у контейнеров нет сети, перезапусти Docker (systemctl restart docker)"
    fi
    echo "$msg"; logline "WARN: $msg"
    logger -t fw-watchdog -p auth.warning "$msg" 2>/dev/null || true
    # Снимок хранит blocklist.de на момент полного обновления: догружаем более свежий сохранённый список.
    # Замки отпускаем: этот режим берёт их сам. Неудача здесь восстановление не портит.
    flock -u 8 2>/dev/null || true; flock -u 9 2>/dev/null || true
    "$DIR/update-fw.sh" --blocklist-cache >/dev/null 2>&1 || true
    exit 0
  fi
  msg="правила inet fw пропали, сторож не смог их вернуть: ${err:-правила не появились}"
  # Одну и ту же беду (то же сообщение при том же fw.nft) пишем один раз, а не каждые 5 минут.
  key=$( { printf '%s' "$msg"; cat "$CACHE"; } | sha256sum | cut -d' ' -f1 )
  [ "$key" != "$(cat "$DIR/.watchdog-error" 2>/dev/null)" ] || exit 1
  printf '%s\n' "$key" > "$DIR/.watchdog-error" 2>/dev/null || true
  echo "$msg" >&2; logline "ERR: $msg"
  logger -t fw-watchdog -p auth.err "$msg" 2>/dev/null || true
  exit 1
fi
WARN_LOG=$(mktemp -t fw-update-warn.XXXXXXXX) || WARN_LOG=/dev/null
RESULT_SET=0
APPLIED=0
# TMP из окружения не трогаем: on_exit удаляет только каталог, созданный самим скриптом.
TMP=
# Любая неожиданная остановка (например, незаданная переменная при set -u) оставляет в last-result «error»,
# чтобы fw-menu не показывал старое «всё в порядке».
on_exit() {
  local rc=$?
  [ -z "${TMP:-}" ] || rm -rf "$TMP"
  [ "$WARN_LOG" = /dev/null ] || rm -f "$WARN_LOG"
  [ -z "${staged_cache:-}" ] || rm -f -- "$staged_cache" 2>/dev/null || true
  [ -z "${staged_rules:-}" ] || rm -f -- "$staged_rules" 2>/dev/null || true
  if [ "$rc" -ne 0 ] && [ "$RESULT_SET" = 0 ] && [ "$DRY" = 0 ] && [ "$MODE" != watchdog ]; then
    printf '%s\n' error > "$DIR/last-result" 2>/dev/null || true
    logline "ERR: обновление неожиданно остановилось (код $rc)"
  fi
}
trap on_exit EXIT
trap 'note "WARN: обновление прервано (Ctrl+C)"; [ "${APPLIED:-0}" = 0 ] || note "WARN: правила уже применены, прервано сохранение копии и кэша"; exit 130' INT
trap 'note "WARN: обновление прервано (сигнал завершения)"; [ "${APPLIED:-0}" = 0 ] || note "WARN: правила уже применены, прервано сохранение копии и кэша"; exit 143' TERM
# strip_ctl: убирает из потока управляющие символы C0, C1 и символы смены направления текста (RLO и подобные).
strip_ctl() {
  tr -d '\000-\010\013-\037\177' | LC_ALL=C sed -E 's/\xC2[\x80-\x9F]//g; s/\xE2\x80[\x8E\x8F\xAA-\xAE]//g; s/\xE2\x81[\xA6-\xA9]//g; s/\xD8\x9C//g'
}
note() {
  # Строка может содержать чужой текст (список, ответ API): режем длину и убираем управляющие символы, чтобы ESC не дошёл до терминала.
  local msg=${1:0:500}
  msg=$(printf '%s' "$msg" | strip_ctl | tr '\n' ' ')
  echo "$msg" >&2; logline "$msg"
  case "$msg" in WARN:*) echo "${msg#WARN: }" >> "$WARN_LOG" 2>/dev/null || true ;; esac
}
# paint КОД ТЕКСТ [ПОТОК]: цвет только в терминале (не в журнале systemd) и без NO_COLOR.
paint() {
  # В тексте бывает чужая строка (причина из списка или файла): управляющие символы убираем, как в note.
  local text
  text=$(printf '%s' "$2" | strip_ctl)
  if [ -t "${3:-1}" ] && [ -z "${NO_COLOR:-}" ]; then printf '\033[%sm%s\033[0m\n' "$1" "$text"
  else printf '%s\n' "$text"; fi
}
record_result() { RESULT_SET=1; [ "$DRY" = 1 ] || printf '%s\n' "$1" > "$DIR/last-result" 2>/dev/null || true; }
fail_keep() {
  note "ERR: $1 — правила не тронуты"; record_result error
  if [ "$DRY" = 1 ]; then paint 31 "ИТОГ: ОШИБКА — проверка не прошла, правила не менялись. Причина: $1" 2 >&2
  else paint 31 "ИТОГ: ОШИБКА — правила не применены, действуют прежние. Причина: $1" 2 >&2; fi
  exit 1
}
fail_save() {
  note "ERR: правила применены, но $1"; record_result error
  paint 31 "ИТОГ: ОШИБКА — правила применены, но $1; после перезагрузки они могут не подняться" 2 >&2
  exit 1
}
verdict() {
  local what=$1 count=0
  [ -s "$WARN_LOG" ] && count=$(wc -l < "$WARN_LOG")
  if [ "$count" -eq 0 ]; then
    paint 32 "ИТОГ: ВСЁ В ПОРЯДКЕ — $what, все источники ответили"
    record_result ok
  else
    paint 33 "ИТОГ: ЕСТЬ ЗАМЕЧАНИЯ — $what, но:"
    head -n 6 "$WARN_LOG" | sed 's/^/  • /'
    [ "$count" -le 6 ] || echo "  • … и ещё $((count-6)) (см. fw-menu → «Журнал ошибок»)"
    record_result warn
  fi
}

exec 9<"$DIR" || fail_keep "не открывается $DIR"
flock -x 9 || fail_keep "не удалось заблокировать обновление"
# Проверка под lock каталога; перед fw-menu отпускаем его: меню может
# держать .apply.lock и ждать каталог при сборке pending.
# Обновление одного blocklist.de (--blocklist) чужие применения не откатывает: этим занимается полное обновление.
if [ "$PENDING" = 0 ] && [ "$DRY" = 0 ] && [ "$BL_ONLY" = 0 ]; then
  while :; do
    rollback_state=
    for state in "$DIR"/.rollback-*; do
      # Только каталоги с настоящим токеном (32 hex): чужое имя меню не примет, и цикл не кончился бы.
      [[ "${state##*/.rollback-}" =~ ^[0-9a-f]{32}$ ]] || continue
      if [ -d "$state" ]; then rollback_state=$state; break; fi
    done
    [ -n "$rollback_state" ] || break
    token=${rollback_state##*/.rollback-}
    if { exec 7>"$DIR/.apply.lock"; } 2>/dev/null && ! flock -n -x 7; then
      exec 7>&-
      break   # меню ждёт подтверждения: дальше сработает «ручное применение ещё не подтверждено»
    fi
    { exec 7>&-; } 2>/dev/null || true
    note "WARN: найдено неподтверждённое применение, откатываю"
    flock -u 9 || fail_keep "не удалось освободить блокировку обновления"
    /usr/local/sbin/fw-menu --rollback "$token" || fail_keep "не удалось откатить применение"
    [ ! -d "$rollback_state" ] || fail_keep "каталог отката остался после отката: $rollback_state"
    flock -x 9 || fail_keep "не удалось заблокировать обновление"
  done
fi
# Таймерный запуск не меняет правила, пока меню ждёт подтверждения.
if [ "$PENDING" = 0 ] && [ "$DRY" = 0 ]; then
  exec 8>"$DIR/.apply.lock" || fail_keep "не открылся lock применения"
  BL_LOCK_BUSY=0
  if ! flock -n -x 8; then
    if [ "$BL_ONLY" != 1 ]; then
      note "WARN: ручное применение ещё не подтверждено — запуск по таймеру пропущен"
      RESULT_SET=1   # это не сбой обновления: last-result остаётся прежним
      paint 33 "ИТОГ: ПРОПУЩЕНО — ручное применение ещё не подтверждено, правила не тронуты" 2 >&2
      exit 1
    fi
    BL_LOCK_BUSY=1   # --blocklist: не ошибка, цепочка таймеров продолжится ниже
  fi
fi
# Журнал ошибок: создаётся закрытым, хранит последние ~500 записей.
[ -e "$ERRLOG" ] || ( umask 077; : > "$ERRLOG" ) 2>/dev/null
if [ -f "$ERRLOG" ] && [ "$(wc -l < "$ERRLOG")" -gt 500 ]; then
  ( umask 077; tail -n 300 "$ERRLOG" > "$ERRLOG.new" ) && mv -f "$ERRLOG.new" "$ERRLOG"
fi
# Файл, сохранённый в Блокноте (CRLF или BOM), source прочитал бы с лишним \r в значениях: лучше сразу сказать, что не так.
conf_windows_check() {
  if grep -q $'\r' "$1" 2>/dev/null || [ "$(head -c 3 "$1" 2>/dev/null | od -An -tx1 | tr -d ' \n')" = efbbbf ]; then
    fail_keep "в ${1##*/} концы строк Windows (CRLF) или метка BOM: пересохрани файл как Unix (LF), UTF-8 без BOM"
  fi
}
[ ! -f "$DIR/fw.conf" ] || conf_windows_check "$DIR/fw.conf"
[ ! -f "$DIR/local.conf" ] || conf_windows_check "$DIR/local.conf"
if [ -f "$DIR/fw.conf" ]; then
  conf_error=$(bash -n "$DIR/fw.conf" 2>&1) || fail_keep "синтаксическая ошибка в fw.conf: ${conf_error:0:200}"
  # bash -n не видит «GEO_PORTS=443 8443» без кавычек: при чтении 8443 запускается как команда и теряется молча.
  conf_error=$( ( source "$DIR/fw.conf" ) 2>&1 >/dev/null ) || true
  [ -z "$conf_error" ] || fail_keep "ошибка при чтении fw.conf: ${conf_error:0:200}"
fi
source "$DIR/fw.conf"
if [ -f "$DIR/local.conf" ]; then
  conf_error=$(bash -n "$DIR/local.conf" 2>&1) || fail_keep "синтаксическая ошибка в local.conf: ${conf_error:0:200}"
  conf_error=$( ( source "$DIR/fw.conf"; source "$DIR/local.conf" ) 2>&1 >/dev/null ) || true
  [ -z "$conf_error" ] || fail_keep "ошибка при чтении local.conf: ${conf_error:0:200}"
  source "$DIR/local.conf"
fi
ZKEEN_URL="${ZKEEN_URL:-https://github.com/jameszeroX/zkeen-ip/releases/latest/download/zkeenip.dat}"
GEO_TAG="${GEO_TAG:-ru}"; MIN_RU="${MIN_RU:-1000}"
case "$MIN_RU" in ''|*[!0-9]*) fail_keep "MIN_RU должен быть целым числом, а в fw.conf стоит «${MIN_RU:0:40}»" ;; esac
[ "${#MIN_RU}" -le 9 ] || fail_keep "MIN_RU слишком велико"
[ -n "${GEO_PORTS:-}" ] || fail_keep "в fw.conf не задан GEO_PORTS (порты под геофильтром)"
API_PORTS="${API_PORTS:-}"; API_ALLOW="${API_ALLOW:-}"
LAN_ALLOW="${LAN_ALLOW-}"
SSH_RATE_LIMIT="${SSH_RATE_LIMIT:-0}"; SSH_PORTS="${SSH_PORTS-}"
BLOCKLIST_SSH="${BLOCKLIST_SSH:-1}"; BLOCKLIST_URL="https://lists.blocklist.de/lists/ssh.txt"
BLOCKLIST_REFRESH_MIN=360; BLOCKLIST_MAX_AGE_MIN=4320
MAX_GROWTH="${MAX_GROWTH:-3}"; MIN_KEEP="${MIN_KEEP:-0.2}"; MAX_CACHE_DAYS="${MAX_CACHE_DAYS:-14}"
# Самая широкая сеть, которую можно принять из чужого списка или анонса ASN.
# Записи из extra.txt проходят тот же порог: слишком широкая запись уходит в wide-pending и ждёт подтверждения.
MIN_PREFIX4="${MIN_PREFIX4:-8}"; MIN_PREFIX6="${MIN_PREFIX6:-16}"
HOOK="${HOOK:-input}"
ZKEEN_MIRRORS="${ZKEEN_MIRRORS-https://raw.githubusercontent.com/jameszeroX/zkeen-ip/master/release/zkeenip.dat https://cdn.jsdelivr.net/gh/jameszeroX/zkeen-ip@master/release/zkeenip.dat https://fastly.jsdelivr.net/gh/jameszeroX/zkeen-ip@master/release/zkeenip.dat}"
[ "$HOOK" = input ] || [ "$HOOK" = prerouting ] || fail_keep "HOOK должен быть input или prerouting"
[[ "$SSH_RATE_LIMIT" =~ ^[0-9]{1,4}$ ]] || fail_keep "SSH_RATE_LIMIT: число новых подключений в минуту (0 — выключено)"
SSH_RATE_LIMIT=$((10#$SSH_RATE_LIMIT))
[[ "$BLOCKLIST_SSH" =~ ^[01]$ ]] || fail_keep "BLOCKLIST_SSH: 1 (включено) или 0 (выключено)"
case "$SSH_PORTS" in *,*) fail_keep "SSH_PORTS: порты перечисляются через пробел, без запятых (например «22 2200»)" ;; esac
for ssh_port in $SSH_PORTS; do
  [[ "$ssh_port" =~ ^[1-9][0-9]{0,4}$ ]] && [ "$ssh_port" -le 65535 ] \
    || fail_keep "SSH_PORTS: порты от 1 до 65535, без нуля в начале (0022 nft прочтёт как восьмеричное число)"
done
[[ "$MIN_PREFIX4" =~ ^([1-9]|[12][0-9]|3[0-2])$ ]] || fail_keep "MIN_PREFIX4 должен быть от 1 до 32"
[[ "$MIN_PREFIX6" =~ ^([1-9][0-9]?|1[01][0-9]|12[0-8])$ ]] || fail_keep "MIN_PREFIX6 должен быть от 1 до 128"
# Предельный размер ответа в байтах: геобаза и всё остальное (списки сканеров, ответы по ASN).
MAX_GEO_BYTES="${MAX_GEO_BYTES:-50000000}"; MAX_LIST_BYTES="${MAX_LIST_BYTES:-20000000}"
MAX_SOURCE_V4="${MAX_SOURCE_V4:-33554432}"
[[ "$MAX_SOURCE_V4" =~ ^[0-9]{1,12}$ ]] || fail_keep "MAX_SOURCE_V4: число IPv4-адресов на один источник"
export FW_MAX_SOURCE_V4="$MAX_SOURCE_V4"
MAX_SOURCE_V6="${MAX_SOURCE_V6:-4194304}"
[[ "$MAX_SOURCE_V6" =~ ^[0-9]{1,12}$ ]] || fail_keep "MAX_SOURCE_V6: число блоков IPv6 /32 на один источник"
export FW_MAX_SOURCE_V6="$MAX_SOURCE_V6"
[[ "$MAX_GEO_BYTES" =~ ^[1-9][0-9]{0,11}$ ]] || fail_keep "MAX_GEO_BYTES должен быть числом байт"
[[ "$MAX_LIST_BYTES" =~ ^[1-9][0-9]{0,11}$ ]] || fail_keep "MAX_LIST_BYTES должен быть числом байт"
python3 -I - "$MAX_GROWTH" "$MIN_KEEP" "$MAX_CACHE_DAYS" <<'PY' || fail_keep "неверные лимиты списков"
import signal; signal.getsignal(signal.SIGINT) is signal.SIG_IGN or signal.signal(signal.SIGINT, signal.SIG_DFL)
import math
import sys
try:
    growth, keep = map(float, sys.argv[1:3])
    days = sys.argv[3]
    assert math.isfinite(growth) and math.isfinite(keep)
    assert growth >= 1 and 0 <= keep <= 1 and days.isdigit()
except (ValueError, AssertionError):
    sys.exit(1)
PY
find "${TMPDIR:-/tmp}" -maxdepth 1 -name 'fw-update*' -user "$(id -u)" -mmin +1440 -exec rm -rf -- {} + 2>/dev/null || true
TMP=$(mktemp -d -t fw-update.XXXXXXXX) || fail_keep "не удалось создать временный каталог"
if [ "$DRY" = 0 ]; then
  find "$SCAN_CACHE" -maxdepth 1 -name '.new.*' -mmin +1440 -delete 2>/dev/null || true
  find "$DIR" -maxdepth 1 \( -name '.asn-new.*' -o -name '.fw.nft.*' \) -mmin +1440 -delete 2>/dev/null || true
fi
: > "$TMP/wide"
: > "$TMP/private"
: > "$TMP/conflict"
export FW_CONFLICT_REPORT="$TMP/conflict"
export FW_WIDE_REPORT="$TMP/wide" FW_WIDE_OK="$DIR/wide-ok.txt"
export FW_PRIVATE_REPORT="$TMP/private" FW_PRIVATE_OK="$DIR/private-ok.txt"
# очистка TMP и WARN_LOG выполняет on_exit

OPENFILTERS="OpenFilters/internet-scanners@main/cidr"
SCAN_FILES=(
  "tread-lightly/CyberOK_Skipa_ips@main/lists/skipa_cidr.txt"
  "shadow-netlab/traffic-guard-lists@main/public/skipa.list"
  "shadow-netlab/traffic-guard-lists@main/public/antiscanner.list"
  "$OPENFILTERS/censys_v4.txt"
  "$OPENFILTERS/shodan_v4.txt"
  "$OPENFILTERS/paloaltonetworks_v4.txt"
  "$OPENFILTERS/shadowserver_v4.txt"
  "$OPENFILTERS/driftnet_v4.txt"
  "$OPENFILTERS/onyphe_v4.txt"
  "$OPENFILTERS/zoomeye_v4.txt"
  "$OPENFILTERS/leakix_v4.txt"
  "$OPENFILTERS/rapid7_v4.txt"
  "$OPENFILTERS/fofa_v4.txt"
  "$OPENFILTERS/quake_v4.txt"
  "$OPENFILTERS/strechoid_v4.txt"
)
ENABLED_PRESETS="skipa antiscanner classic fofa"
if [ -f "$DIR/presets.conf" ]; then
  ENABLED_PRESETS=$(sed 's/#.*//; s/\r//g; 1s/^\xEF\xBB\xBF//' "$DIR/presets.conf")
fi
selected_presets=""
for preset in $ENABLED_PRESETS; do
  case "$preset" in
    skipa|antiscanner|classic|fofa) ;;
    *) fail_keep "неизвестный пресет $preset" ;;
  esac
  selected_presets+=" $preset"
done
ALL_SCAN_FILES=("${SCAN_FILES[@]}")
SCAN_FILES=()
for spec in "${ALL_SCAN_FILES[@]}"; do
  case "${spec##*/}" in
    skipa_cidr.txt|skipa.list) preset=skipa ;;
    antiscanner.list) preset=antiscanner ;;
    fofa_v4.txt|quake_v4.txt) preset=fofa ;;
    *) preset=classic ;;
  esac
  if [[ "$selected_presets " == *" $preset "* ]]; then
    SCAN_FILES+=("$spec")
  fi
done

V4='^([0-9]{1,3}\.){3}[0-9]{1,3}(/([1-9]|[12][0-9]|3[0-2]))?$'
V6='^[0-9a-fA-F]*:[0-9a-fA-F:]*(/([1-9][0-9]?|1[01][0-9]|12[0-8]))?$'
# ::ffff:a.b.c.d (IPv4 в записи IPv6) приводится к обычному IPv4: иначе он не попал бы ни в один набор.
debom() { LC_ALL=C sed 's/\xEF\xBB\xBF//g' "$@"; }   # метка порядка байтов UTF-8 из Блокнота Windows
# unmap_hex: ::ffff:cb00:710a (и с префиксом от /96) превращается в 203.0.113.10; остальное проходит как есть.
unmap_hex() {
  LC_ALL=C awk '
    function hx(s,  i, v) { v = 0; s = tolower(s); for (i = 1; i <= length(s); i++) v = v * 16 + index("0123456789abcdef", substr(s, i, 1)) - 1; return v }
    function zeros(s) { return s ~ /^0+$/ && length(s) <= 4 }
    function dotted(s,  a) {
      if (s !~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/) return 0
      split(s, a, ".")
      return length(a[1]) <= 3 && length(a[2]) <= 3 && length(a[3]) <= 3 && length(a[4]) <= 3 && a[1] + 0 <= 255 && a[2] + 0 <= 255 && a[3] + 0 <= 255 && a[4] + 0 <= 255
    }
    # expand: раскрывает «::» в восемь групп g[1..8]; 1 — получилось, 0 — запись не похожа на IPv6
    function expand(s, g,  k, left, right, nl, nr, l, r, i) {
      delete g
      if (s ~ /:::/) return 0
      k = index(s, "::")
      if (k) {
        left = substr(s, 1, k - 1); right = substr(s, k + 2)
        if (index(right, "::")) return 0
        nl = (left == "") ? 0 : split(left, l, ":"); nr = (right == "") ? 0 : split(right, r, ":")
        if (nl + nr > 7) return 0
        for (i = 1; i <= nl; i++) g[i] = l[i]
        for (i = 1; i <= 8 - nl - nr; i++) g[nl + i] = "0"
        for (i = 1; i <= nr; i++) g[8 - nr + i] = r[i]
      } else if (split(s, g, ":") != 8) return 0
      for (i = 1; i <= 8; i++) if (g[i] !~ /^[0-9a-fA-F]+$/ || length(g[i]) > 4) return 0
      return 1
    }
    {
      base = $0; pref = ""; slash = index($0, "/")
      if (slash) { base = substr($0, 1, slash - 1); pref = substr($0, slash + 1) }
      out = ""
      if (pref == "" || (pref ~ /^[0-9]+$/ && pref + 0 >= 96 && pref + 0 <= 128)) {
        b = base; dtail = ""
        if (match(b, /:[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/) && dotted(substr(b, RSTART + 1))) { dtail = substr(b, RSTART + 1); b = substr(b, 1, RSTART - 1) ":0:0" }
        if (b ~ /^[0-9a-fA-F:]+$/ && expand(b, g) && zeros(g[1]) && zeros(g[2]) && zeros(g[3]) && zeros(g[4]) && zeros(g[5]) && tolower(g[6]) == "ffff") {
          if (dtail != "") out = dtail
          else { hi = hx(g[7]); lo = hx(g[8]); out = sprintf("%d.%d.%d.%d", int(hi / 256), hi % 256, int(lo / 256), lo % 256) }
        }
      }
      if (out == "") print $0
      else {
        if (pref != "" && pref + 0 < 128) out = out "/" (pref - 96)
        print out
      }
    }'
}
clean() { debom "$@" 2>/dev/null | LC_ALL=C sed -E 's/#.*//; s/[[:space:]]//g; s/^::[fF]{4}:([0-9]+(\.[0-9]+){3})$/\1/' | LC_ALL=C grep -v '^$' | unmap_hex; }
split() { clean "$1" | grep -E "$V4" | sort -u > "$2"; clean "$1" | grep -E "$V6" | sort -u > "$3"; }
# split_addrs ИСТОЧНИК ФАЙЛ_V4 ФАЙЛ_V6 МЕТКА ИМЕНА [МИН_V4 МИН_V6]: один разбор адресов и подсетей (Unicode-пробелы, комментарии, BOM,
# ::ffff: → IPv4, канонический вид для nft). ИМЕНА=1 — DDNS-имена пропускаются (их адреса приходят отдельно). Непонятная запись или
# сеть уже МИН_ПРЕФИКСА останавливает обновление: молча терять адрес нельзя.
split_addrs() {
  local out
  if ! out=$(python3 -I - "$1" "$2" "$3" "$4" "$5" "${6:-1}" "${7:-1}" 2>&1 <<'PY'
import signal; signal.getsignal(signal.SIGINT) is signal.SIG_IGN or signal.signal(signal.SIGINT, signal.SIG_DFL)
import ipaddress
import re
import sys
source, out4, out6, label, names, min4, min6 = sys.argv[1:8]
limits = {4: int(min4), 6: int(min6)}
NAME = re.compile(r"^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
found = {4: set(), 6: set()}
warnings = []
def valid_net(text):
    try:
        ipaddress.ip_network(text)
    except ValueError:
        return False
    return True
try:
    with open(source, "rb") as handle:
        raw_bytes = handle.read()
except OSError:
    raw_bytes = b""
text = raw_bytes.decode("utf-8", "surrogateescape").replace("﻿", "")
for number, raw in enumerate(text.splitlines(), 1):
    value = "".join(raw.partition("#")[0].split())
    if not value:
        continue
    shown = "".join(ch if ch.isprintable() else (f"\\u{ord(ch):04x}" if ord(ch) > 0xff else f"\\x{ord(ch):02x}") for ch in value[:60])
    try:
        address, slash, prefix = value.partition("/")
        if "%" in value:
            raise ValueError("зона интерфейса")
        if slash and not re.fullmatch(r"[1-9][0-9]{0,2}|0", prefix):
            raise ValueError("префикс")
        if ":" not in address and re.search(r"(^|\.)0[0-9]", address):
            raise ValueError("ноль в начале числа")
        network = ipaddress.ip_network(value, strict=False)
    except ValueError:
        if names == "1" and NAME.match(value.lower()):
            continue
        pieces = raw.partition("#")[0].split()
        if len(pieces) > 1 and all(valid_net(piece) for piece in pieces):
            sys.exit(f"{label}: в одной строке несколько записей (запись {number}): «{shown}» — пиши по одной записи в строке")
        sys.exit(f"{label}: «{shown}» (запись {number}) не похожа на адрес или подсеть (в IPv4 без нулей в начале чисел, без зоны интерфейса)")
    if network.version == 6 and network.prefixlen >= 96 and network.network_address.ipv4_mapped is not None:
        network = ipaddress.ip_network((network.network_address.ipv4_mapped, network.prefixlen - 96))
    if limits[4] == 4:
        if (network.is_unspecified or network.is_loopback or network.is_multicast or network.is_link_local
                or (network.version == 4 and network.network_address == ipaddress.ip_address("255.255.255.255"))):
            sys.exit(f"{label}: «{shown}» (запись {number}) — служебный адрес, в доверенные он не годится")
    if network.prefixlen < limits[network.version]:
        if limits[4] == 1:
            # extra.txt: сеть на весь интернет пропускается, остальные записи применяются
            warnings.append(f"WARN: {label}: запись {number} «{shown}» закрыла бы весь интернет — она пропущена, остальные записи применены")
            continue
        sys.exit(f"{label}: сеть «{shown}» (запись {number}) слишком широкая: она открыла бы доступ почти всем адресам")
    if limits[4] == 4 and label.startswith("trusted") and network.prefixlen < (16 if network.version == 4 else 32):
        warnings.append(f"WARN: {label}: сеть «{shown}» (запись {number}) очень широкая — из блокировок выпадет много адресов")
    found[network.version].add(network)
for version, path in ((4, out4), (6, out6)):
    with open(path, "w", encoding="utf-8") as handle:
        for network in sorted(found[version], key=lambda item: (int(item.network_address), item.prefixlen)):
            handle.write((str(network.network_address) if network.prefixlen == network.max_prefixlen else str(network)) + "\n")
for warning in warnings:
    print(warning, file=sys.stderr)
PY
); then fail_keep "$out"; fi
  [ -z "$out" ] || while IFS= read -r warn_line; do note "$warn_line"; done <<< "$out"
}

# Свои списки с GitHub: /opt/fw/sources.txt, на строку одна запись
# «владелец/репозиторий@ветка/путь». Они проходят ту же проверку, зеркала и кэш,
# что и штатные; пресеты на них не влияют. Имя файла кэша содержит отпечаток
# записи, чтобы одноимённые файлы из разных репозиториев не затирали друг друга.
SCAN_NAMES=()
for spec in "${SCAN_FILES[@]}"; do SCAN_NAMES+=("${spec##*/}"); done
SOURCE_SPEC='^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+@[A-Za-z0-9._-]+/[A-Za-z0-9._~+/-]+$'
GIST_SPEC='^gist:[A-Za-z0-9-]+/[0-9a-f]{4,40}/[A-Za-z0-9._-]+$'
custom_total=0
if [ -f "$DIR/sources.txt" ]; then
  while IFS= read -r spec; do
    if { ! [[ "$spec" =~ $SOURCE_SPEC ]] && ! [[ "$spec" =~ $GIST_SPEC ]]; } || [[ "$spec" == *..* || "$spec" == *//* || "$spec" == */ || "${spec##*/}" == . ]]; then
      fail_keep "некорректная запись в sources.txt: $spec"
    fi
    digest=$(printf '%s' "$spec" | sha256sum) || fail_keep "не посчитался отпечаток записи $spec"
    SCAN_FILES+=("$spec")
    SCAN_NAMES+=("custom_${digest:0:8}_${spec##*/}")
    custom_total=$((custom_total+1))
  done < <(clean "$DIR/sources.txt")
fi

# Отчёты по одному источнику: попадают в общие, только если данные источника (или его кэша) пошли в правила.
src_reports_reset() { : > "$TMP/src.wide"; : > "$TMP/src.private"; : > "$TMP/src.conflict"; }
src_reports_commit() { cat "$TMP/src.wide" >> "$TMP/wide"; cat "$TMP/src.private" >> "$TMP/private"; cat "$TMP/src.conflict" >> "$TMP/conflict"; src_reports_reset; }
CACHE_REJECTED=0; FETCH_FILTERED=0

# wide_finish: итог по слишком широким сетям. Они пропущены и не блокируются, пока их не подтвердят в fw-menu.
wide_finish() {
  local count
  if [ -s "$TMP/wide" ]; then
    sort -u "$TMP/wide" > "$TMP/wide.sorted"
    count=$(wc -l < "$TMP/wide.sorted")
    if cp "$TMP/wide.sorted" "$DIR/wide-pending.txt.new" && mv -f "$DIR/wide-pending.txt.new" "$DIR/wide-pending.txt"; then :; else
      logline "WARN: не записался wide-pending.txt"
    fi
    note "WARN: пропущено слишком широких сетей: $count — они не блокируются, пока ты их не подтвердишь (fw-menu → «Проверить и применить правила»)"
  else
    rm -f "$DIR/wide-pending.txt"
  fi
}

# private_finish: частные сети из списков не блокируются без разрешения; здесь итог и готовая команда.
private_finish() {
  local count first net src
  if [ -s "$TMP/private" ]; then
    sort -u "$TMP/private" > "$TMP/private.sorted"
    count=$(wc -l < "$TMP/private.sorted")
    if cp "$TMP/private.sorted" "$DIR/private-pending.txt.new" && mv -f "$DIR/private-pending.txt.new" "$DIR/private-pending.txt"; then :; else
      logline "WARN: не записался private-pending.txt"
    fi
    first=$(head -n 1 "$TMP/private.sorted")
    net=${first##*$'\t'}; src=${first%%$'\t'*}
    note "WARN: из списков пропущено частных сетей: $count (первая: $net из $src). Они не блокируются. Если нужны: fw-menu --allow-private $net $src"
  else
    rm -f "$DIR/private-pending.txt"
  fi
}

# conflict_finish: итог по подтверждённым сетям, которые вместе закрыли бы весь интернет, и по недействующим /0 и /1 в wide-ok.txt.
conflict_finish() {
  local count first
  [ -s "$TMP/conflict" ] || return 0
  sort -u "$TMP/conflict" > "$TMP/conflict.sorted"
  count=$(awk -F'\t' '$1=="cover"' "$TMP/conflict.sorted" | wc -l)
  if [ "$count" -gt 0 ]; then
    first=$(awk -F'\t' '$1=="cover"{print $3; exit}' "$TMP/conflict.sorted")
    note "WARN: подтверждённые широкие сети вместе закрыли бы весь интернет, поэтому они пропущены и не блокируются: $count (первая: $first). Проверь wide-ok.txt"
  fi
  count=$(awk -F'\t' '$1=="ignored"' "$TMP/conflict.sorted" | wc -l)
  if [ "$count" -gt 0 ]; then
    first=$(awk -F'\t' '$1=="ignored"{print $2 ": " $3; exit}' "$TMP/conflict.sorted")
    note "WARN: в файле разрешений есть сети /0 или /1 — они не действуют: $count ($first). Удали эти строки"
  fi
}

# normalize_scanners ИСТОЧНИК НАЗНАЧЕНИЕ [МИН_ПРЕФИКС_V4 МИН_ПРЕФИКС_V6]
# Без порогов отклоняется только сеть, покрывающая всё семейство адресов.
normalize_scanners() {
  python3 -I - "$1" "$2" "${3:-1}" "${4:-1}" <<'PY'
import signal; signal.getsignal(signal.SIGINT) is signal.SIG_IGN or signal.signal(signal.SIGINT, signal.SIG_DFL)
import ipaddress
import os
from pathlib import Path
import sys

source, destination = map(Path, sys.argv[1:3])
minimum = {4: int(sys.argv[3]), 6: int(sys.argv[4])}
cut = {4: int(os.environ.get("FW_CUT4") or minimum[4]), 6: int(os.environ.get("FW_CUT6") or minimum[6])}
by_version = {4: [], 6: []}
entries = {4: [], 6: []}  # (исходная сеть, её части после выреза частных, широкая ли она)
MAPPED = ipaddress.ip_network("::ffff:0:0/96")
approved = set()
service_nets = [ipaddress.ip_network(item) for item in
                ("0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "::/128", "::1/128", "fe80::/10", "ff00::/8")]
service_dropped = 0
okfile = os.environ.get("FW_WIDE_OK")
report_path = os.environ.get("FW_WIDE_REPORT")
conflict_path = os.environ.get("FW_CONFLICT_REPORT")
label = os.environ.get("FW_WIDE_LABEL", "")
skipped = []
conflicts = []
def read_ok(path):
    # Сети /0 и /1 подтвердить нельзя: такая запись игнорируется и попадает в отчёт.
    pairs, anynet = set(), set()
    try:
        for raw_ok in Path(path).read_text(encoding="utf-8-sig", errors="replace").splitlines():
            text_ok = raw_ok.partition("#")[0].strip()
            if not text_ok:
                continue
            owner, tab, text_net = text_ok.partition("\t")
            if not tab:
                owner, text_net = "", text_ok
            try:
                net_ok = ipaddress.ip_network(text_net.strip())
            except ValueError:
                continue
            if net_ok.prefixlen <= 1:
                conflicts.append(("ignored", os.path.basename(str(path)), net_ok))
                continue
            if owner.strip():
                pairs.add((owner.strip(), net_ok))
            else:
                anynet.add(net_ok)
    except (OSError, ValueError):
        pass
    return pairs, anynet
approved_any = set()
private_ok, private_any = set(), set()
if okfile:
    approved, approved_any = read_ok(okfile)
if os.environ.get("FW_PRIVATE_OK"):
    private_ok, private_any = read_ok(os.environ["FW_PRIVATE_OK"])
PRIVATE_NETS = [ipaddress.ip_network(item) for item in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7")]
SPECIAL_NETS = [ipaddress.ip_network(item) for item in ("2002::/16", "2001::/32", "64:ff9b::/96", "64:ff9b:1::/48")]
private_report = os.environ.get("FW_PRIVATE_REPORT")
private_skipped = []
final_pass = os.environ.get("FW_FINAL_PASS") == "1"
max_v4 = int(os.environ.get("FW_MAX_SOURCE_V4", "33554432"))
max_v6 = int(os.environ.get("FW_MAX_SOURCE_V6", "4194304"))
def allowed(network, pairs, anynet):
    return network in anynet or (label, network) in pairs
def add_net(network, wide):
    privs = []
    # Сеть, внутри которой лежит неразрешённая частная сеть, режется: частная часть вырезается и попадает в отчёт.
    pieces = [network]
    if not final_pass:
        for private in PRIVATE_NETS:
            if private.version != network.version or not network.overlaps(private) or network.subnet_of(private):
                continue
            if allowed(private, private_ok, private_any):
                continue
            if not private_report:
                raise ValueError(f"сеть {network} содержит частную сеть {private}, которая не блокируется без разрешения (fw-menu --allow-private {private} {label})")
            privs.append(private)
            cut_pieces = []
            for piece in pieces:
                if piece.subnet_of(private):
                    continue
                if private.subnet_of(piece):
                    cut_pieces.extend(piece.address_exclude(private))
                else:
                    cut_pieces.append(piece)
            pieces = cut_pieces
    entries[network.version].append((network, pieces, wide, privs))
try:
    for raw in source.read_text(encoding="utf-8-sig").splitlines():
        value = raw.partition("#")[0].strip()
        if not value:
            continue
        network = ipaddress.ip_network(value)
        if network.version == 6 and network.subnet_of(MAPPED):
            network = ipaddress.ip_network((ipaddress.IPv4Address(int(network.network_address) & 0xFFFFFFFF), network.prefixlen - 96))
        if any(network.version == item.version and network.subnet_of(item) for item in service_nets):
            service_dropped += 1
            continue
        if not final_pass and any(network.version == item.version and network.subnet_of(item) for item in PRIVATE_NETS) and not allowed(network, private_ok, private_any):
            if not private_report:
                raise ValueError(f"частная сеть {network} не блокируется без разрешения (fw-menu --allow-private {network} {label})")
            private_skipped.append(network)
            continue
        too_wide = network.prefixlen < minimum[network.version]
        special = not final_pass and any(network.version == item.version and network.overlaps(item) for item in SPECIAL_NETS)
        if (too_wide or special) and not allowed(network, approved, approved_any):
            if not report_path:
                raise ValueError(f"слишком широкая или особая сеть {network} (порог /{minimum[network.version]})")
            skipped.append(network)
            continue
        add_net(network, too_wide or special)
    # Подтверждённые широкие сети вместе не должны закрывать всё семейство адресов (частные и служебные дыры не в счёт):
    # такие сети пропускаются, обновление идёт дальше.
    for version in (4, 6):
        holes = [item for item in PRIVATE_NETS + service_nets if item.version == version]
        def covers(items):
            return any(item.prefixlen == 0 for item in ipaddress.collapse_addresses(
                [piece for _, pieces, _, _ in items for piece in pieces] + holes))
        if covers(entries[version]):
            kept = [item for item in entries[version] if item[0].prefixlen >= cut[version]]
            conflicts.extend(("cover", label or "итог", item[0]) for item in entries[version] if item[0].prefixlen < cut[version])
            entries[version] = kept
            if covers(entries[version]):
                raise ValueError("список закрыл бы весь интернет: убери из источников и из wide-ok.txt очень широкие сети")
    for version in (4, 6):
        by_version[version] = [piece for _, pieces, _, _ in entries[version] for piece in pieces]
        private_skipped.extend(item for _, _, _, privs in entries[version] for item in privs)
    lines = []
    # Предел считается по записям не шире порога: широкие сети человек подтверждает отдельно.
    total_v4 = sum(item.num_addresses for item in ipaddress.collapse_addresses(
        [piece for _, pieces, wide, _ in entries[4] if not wide for piece in pieces]))
    total_v6 = sum(max(1, item.num_addresses >> 96) for item in ipaddress.collapse_addresses(
        [piece for _, pieces, wide, _ in entries[6] if not wide for piece in pieces]))
    for networks in by_version.values():
        for network in ipaddress.collapse_addresses(networks):
            lines.append(str(network.network_address) if network.prefixlen == network.max_prefixlen else str(network))
    if total_v4 > max_v4 and not final_pass:
        raise ValueError(f"источник охватывает {total_v4} IPv4-адресов — больше предела {max_v4} (MAX_SOURCE_V4)")
    if total_v6 > max_v6 and not final_pass:
        raise ValueError(f"источник охватывает {total_v6} блоков IPv6 /32 — больше предела {max_v6} (MAX_SOURCE_V6)")
    destination.write_text("".join(line + "\n" for line in lines), encoding="utf-8")
    if service_dropped:
        print(f"INFO: из списка убрано служебных сетей (loopback, link-local, multicast): {service_dropped}", file=sys.stderr)
    if skipped and report_path:
        with open(report_path, "a", encoding="utf-8") as report_file:
            for item in skipped:
                report_file.write(f"{label}\t{item}\n")
    if private_skipped and private_report:
        with open(private_report, "a", encoding="utf-8") as report_file:
            for item in private_skipped:
                report_file.write(f"{label}\t{item}\n")
    if conflicts and conflict_path:
        with open(conflict_path, "a", encoding="utf-8") as report_file:
            for kind, owner, item in conflicts:
                report_file.write(f"{kind}\t{owner}\t{item}\n")
except (OSError, ValueError) as error:
    sys.exit(str(error))
PY
}

# Отбирает только актуальный кэш и сравнивает размеры списков по числу строк.
cache_fresh() {
  [ -s "$1" ] || return 1
  if ! python3 -I - "$1" "$MAX_CACHE_DAYS" <<'PY'
import signal; signal.getsignal(signal.SIGINT) is signal.SIG_IGN or signal.signal(signal.SIGINT, signal.SIG_DFL)
from pathlib import Path
import sys, time
path = Path(sys.argv[1])
sys.exit(0 if -3600 <= time.time() - path.stat().st_mtime <= int(sys.argv[2]) * 86400 else 1)
PY
  then
    note "WARN: кэш ${1##*/} старше $MAX_CACHE_DAYS дней, пропускаю"
    return 1
  fi
}
# drop_cache ФАЙЛ: удаляет повреждённый кэш; при --dry ничего не трогает.
drop_cache() { [ "$DRY" = 1 ] || rm -f -- "$1"; }
# cache_valid ФАЙЛ ИМЯ: кэш пригоден, если каждая строка — сеть, как её прочитает normalize_scanners. Иначе он удаляется (при --dry остаётся).
cache_valid() {
  local cache=$1 label=$2
  if [ -d "$cache" ]; then note "WARN: на месте кэша $label лежит каталог, а не файл (удалите его вручную): источник в этот раз пропущен"; return 1; fi
  if python3 -I - "$cache" <<'PY'
import signal; signal.getsignal(signal.SIGINT) is signal.SIG_IGN or signal.signal(signal.SIGINT, signal.SIG_DFL)
import ipaddress
from pathlib import Path
import sys
try:
    for raw in Path(sys.argv[1]).read_text(encoding="utf-8-sig").splitlines():
        value = raw.partition("#")[0].strip()
        if value and ipaddress.ip_network(value).prefixlen == 0:
            raise ValueError("0")
except (OSError, ValueError, RecursionError):
    sys.exit(1)
PY
  then return 0; fi
  drop_cache "$cache"
  if [ "$DRY" = 1 ]; then note "WARN: кэш $label повреждён, источник в этот раз пропущен (при --dry кэш не удаляется)"
  else note "WARN: кэш $label повреждён и удалён, источник в этот раз пропущен"; fi
  return 1
}
# approval_newer ФАЙЛ КЭШ МЕТКА: в файле разрешений есть строка этого источника (или старая строка без источника), и файл новее кэша.
approval_newer() {
  [ -f "$1" ] && [ "$1" -nt "$2" ] || return 1
  awk -F'\t' -v label="$3" '{ sub(/#.*/, ""); gsub(/^[ \t]+|[ \t]+$/, ""); if ($0 == "") next; if (NF == 1 || $1 == label) found = 1 } END { exit found ? 0 : 1 }' "$1"
}

growth_ok() {
  local fresh=$1 cache=$2 label=$3
  if [ -d "$cache" ]; then note "WARN: на месте кэша $label лежит каталог, а не файл (удалите его вручную): сравнение размера пропущено"; return 0; fi
  cache_fresh "$cache" || return 0
  # Подтверждённая человеком сеть законно меняет размер списка: после подтверждения сравнение пропускается один раз.
  if approval_newer "$DIR/wide-ok.txt" "$cache" "${3:-}" || approval_newer "$DIR/private-ok.txt" "$cache" "${3:-}"; then return 0; fi
  local rc=0
  python3 -I - "$fresh" "$cache" "$MAX_GROWTH" "$MIN_KEEP" <<'PY' || rc=$?
import signal; signal.getsignal(signal.SIGINT) is signal.SIG_IGN or signal.signal(signal.SIGINT, signal.SIG_DFL)
from pathlib import Path
import sys
import ipaddress
def sizes(path):
    networks = [ipaddress.ip_network(line.partition('#')[0].strip(), strict=False)
                for line in Path(path).read_text(encoding='utf-8-sig').splitlines() if line.partition('#')[0].strip()]
    return (len(networks),
            sum(network.num_addresses for network in networks if network.version == 4),
            sum(max(1, network.num_addresses // (1 << 64)) for network in networks if network.version == 6))
try:
    old = sizes(sys.argv[2])
except (OSError, ValueError, RecursionError):
    sys.exit(2)  # кэш повреждён: сравнивать не с чем
new = sizes(sys.argv[1])
growth, keep = float(sys.argv[3]), float(sys.argv[4])
sys.exit(0 if all(not previous or keep * previous <= current <= growth * previous
                  for current, previous in zip(new, old)) else 1)
PY
  case "$rc" in
    0) return 0 ;;
    2) drop_cache "$cache"
       if [ "$DRY" = 1 ]; then note "WARN: кэш $label повреждён, сравнение размера пропущено (при --dry кэш не удаляется)"
       else note "WARN: кэш $label повреждён и удалён, сравнение размера пропущено"; fi
       return 0 ;;
    *) rm -f -- "$fresh"; note "WARN: аномальный размер списка $label, использую кэш"; return 1 ;;
  esac
}

# cache_filtered МЕТКА КЭШ РЕЗУЛЬТАТ: кэш проходит те же проверки (частные, особые, широкие сети, предел), что и свежие данные.
cache_filtered() {
  if FW_WIDE_LABEL="$1" normalize_scanners "$2" "$3" "$MIN_PREFIX4" "$MIN_PREFIX6" 2> "$TMP/cache.err"; then
    [ ! -s "$TMP/cache.err" ] || cat "$TMP/cache.err" >&2
    return 0
  fi
  CACHE_REJECTED=1
  note "WARN: кэш $1 не прошёл проверку и не используется: $(head -c 200 "$TMP/cache.err" 2>/dev/null)"
  return 1
}

# asn_prefixes ASN ОТВЕТ_RIPESTAT НАЗНАЧЕНИЕ
# Проверяет ответ и пишет анонсированные сети. Пустой файл — у ASN нет анонсов.
asn_prefixes() {
  python3 -I - "$1" "$2" "$3" "$MIN_PREFIX4" "$MIN_PREFIX6" <<'PY'
import signal; signal.getsignal(signal.SIGINT) is signal.SIG_IGN or signal.signal(signal.SIGINT, signal.SIG_DFL)
import ipaddress
import json
import os
from pathlib import Path
import sys

asn, source, destination = sys.argv[1], Path(sys.argv[2]), Path(sys.argv[3])
minimum = {4: int(sys.argv[4]), 6: int(sys.argv[5])}
approved = set()
okfile = os.environ.get("FW_WIDE_OK")
report_path = os.environ.get("FW_WIDE_REPORT")
label = os.environ.get("FW_WIDE_LABEL", "")
skipped = []
def read_ok(path):
    pairs, anynet = set(), set()
    try:
        for raw_ok in Path(path).read_text(encoding="utf-8-sig", errors="replace").splitlines():
            text_ok = raw_ok.partition("#")[0].strip()
            if not text_ok:
                continue
            owner, tab, text_net = text_ok.partition("\t")
            if not tab:
                owner, text_net = "", text_ok
            try:
                net_ok = ipaddress.ip_network(text_net.strip())
            except ValueError:
                continue
            if owner.strip():
                pairs.add((owner.strip(), net_ok))
            else:
                anynet.add(net_ok)
    except (OSError, ValueError):
        pass
    return pairs, anynet
approved_any = set()
if okfile:
    approved, approved_any = read_ok(okfile)
label = asn
try:
    payload = json.loads(source.read_text(encoding="utf-8"))
    resource = str(payload["data"]["resource"]).upper().removeprefix("AS")
    if payload["status"] != "ok" or resource != asn[2:]:
        raise ValueError("неожиданный ответ RIPEstat")
    lines = []
    for item in payload["data"]["prefixes"]:
        network = ipaddress.ip_network(item["prefix"])
        if network.version == 6 and network.subnet_of(ipaddress.ip_network("::ffff:0:0/96")):
            network = ipaddress.ip_network((ipaddress.IPv4Address(int(network.network_address) & 0xFFFFFFFF), network.prefixlen - 96))
        if network.prefixlen < minimum[network.version] and not (network in approved_any or (label, network) in approved):
            if not report_path:
                raise ValueError(f"слишком широкая сеть {network} (порог /{minimum[network.version]})")
            skipped.append(network)
            continue
        lines.append(str(network))
    destination.write_text("".join(line + "\n" for line in sorted(set(lines))), encoding="utf-8")
    if skipped and report_path:
        with open(report_path, "a", encoding="utf-8") as report_file:
            for item in skipped:
                report_file.write(f"{label}\t{item}\n")
except (OSError, AttributeError, KeyError, TypeError, ValueError, RecursionError) as error:
    sys.exit(str(error) or "некорректный ответ RIPEstat")
PY
}

# dl ПРЕДЕЛ_БАЙТ ФАЙЛ АРГУМЕНТЫ_CURL...: скачивает в файл не больше предела; больше — отказ (код 1).
dl() {
  local limit=$1 target=$2 code size
  shift 2
  DL_REJECTED=0
  command curl -fs --max-filesize "$limit" "$@" | head -c "$((limit + 1))" > "$target"
  code=${PIPESTATUS[0]}
  size=$(wc -c < "$target" 2>/dev/null || echo 0)
  if [ "$size" -gt "$limit" ]; then
    rm -f -- "$target"
    note "WARN: ответ${DL_WHAT:+ источника $DL_WHAT} больше предела $limit байт — отброшен"
    DL_REJECTED=1
    return 1
  fi
  return "$code"
}

# blocklist.de: скачивание и проверка. В список попадают только отдельные публичные адреса.
fetch_blocklist() {
  dl "$MAX_LIST_BYTES" "$TMP/bl_raw" --proto '=https' --proto-redir '=https' --connect-timeout 4 --max-time 15 "$BLOCKLIST_URL" || return 1
  python3 -I - "$TMP/bl_raw" "$1" <<'PY'
import signal; signal.getsignal(signal.SIGINT) is signal.SIG_IGN or signal.signal(signal.SIGINT, signal.SIG_DFL)
import ipaddress
from pathlib import Path
import sys
SKIP = [ipaddress.ip_network(net) for net in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16",
    "224.0.0.0/4", "240.0.0.0/4", "::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8")]
found = set()
for line in Path(sys.argv[1]).read_text(encoding="utf-8", errors="replace").splitlines():
    line = line.partition("#")[0].strip()
    if not line:
        continue
    try:
        address = ipaddress.ip_address(line)
    except ValueError:
        sys.exit("в списке не адрес: " + repr(line[:40]))
    if address.version == 6 and address.ipv4_mapped:
        address = address.ipv4_mapped  # ::ffff:10.0.0.5 — это тот же частный адрес, фильтр должен его видеть
    if any(address.version == net.version and address in net for net in SKIP):
        continue
    found.add(address)
if not found or len(found) > 200000:
    sys.exit("в списке %d адресов" % len(found))
Path(sys.argv[2]).write_text("".join(f"{a}\n" for a in sorted(found, key=lambda a: (a.version, int(a)))), encoding="utf-8")
PY
}
# Файл не старше N минут (кэш списка живёт недолго: в нём адреса за двое суток).
bl_younger_than() { [ -s "$1" ] && [ -n "$(find "$1" -maxdepth 0 -mmin "-$2" ! -newermt 'now + 1 hour' 2>/dev/null)" ]; }

# schedule_blocklist: следующее обновление списка через 6 часов (разовый таймер systemd, живёт до перезагрузки;
# после неё цепочку заново запускает ближайшее суточное обновление).
schedule_blocklist() {
  [ "$DRY" = 0 ] && [ "$BLOCKLIST_SSH" = 1 ] || return 0
  command -v systemd-run >/dev/null || return 0
  systemctl is-enabled --quiet fw-update.timer 2>/dev/null || return 0
  systemctl stop 'fw-blocklist-*.timer' >/dev/null 2>&1 || true
  systemd-run --quiet --collect --unit="fw-blocklist-$(date +%s)" --on-active=6h "$DIR/update-fw.sh" --blocklist >/dev/null 2>&1 || true
}
if [ "$BL_ONLY" = 1 ]; then
  [ "$BLOCKLIST_SSH" = 1 ] || exit 0
  if [ "${BL_LOCK_BUSY:-0}" = 1 ]; then
    echo "Идёт применение правил, список обновится позже"; [ "$BL_CACHE_ONLY" = 1 ] || schedule_blocklist; exit 0
  fi
  systemctl is-enabled --quiet fw-update.timer 2>/dev/null || exit 0   # автообновление выключено вручную
  for state in "$DIR"/.rollback-*; do
    [ -d "$state" ] || continue
    [[ "${state##*/.rollback-}" =~ ^[0-9a-f]{32}$ ]] || continue
    echo "Идёт применение правил, список обновится позже"; exit 0
  done
  if ! nft list set inet fw bl4 >/dev/null 2>&1 || ! nft list set inet fw bl6 >/dev/null 2>&1; then
    echo "Правила blocklist.de ещё не загружены, список обновится при полном обновлении"; exit 0
  fi
  BL_CACHE=$SCAN_CACHE/blocklist_ssh
  if [ "$BL_CACHE_ONLY" = 1 ]; then
    bl_younger_than "$BL_CACHE" "$BLOCKLIST_MAX_AGE_MIN" || exit 0   # нет свежего кэша: остаётся список из снимка
    cat "$BL_CACHE" > "$TMP/bl_new" || exit 0
  elif ! fetch_blocklist "$TMP/bl_new" || ! growth_ok "$TMP/bl_new" "$BL_CACHE" "blocklist.de SSH"; then
    note "WARN: список blocklist.de недоступен или подозрителен, оставляю прежний"
    schedule_blocklist; exit 0
  fi
  split "$TMP/bl_new" "$TMP/bl4" "$TMP/bl6"
  {
    for family in 4 6; do
      echo "flush set inet fw bl$family"
      [ ! -s "$TMP/bl$family" ] || echo "add element inet fw bl$family { $(paste -sd, "$TMP/bl$family") }"
    done
  } > "$TMP/bl.nft"
  nft -c -f "$TMP/bl.nft" || fail_keep "nft -c не принял список blocklist.de"
  nft -f "$TMP/bl.nft" || fail_keep "nft не применил список blocklist.de"
  if [ "$BL_CACHE_ONLY" = 1 ]; then echo "blocklist.de SSH загружен из кэша: $(cat "$TMP/bl4" "$TMP/bl6" | wc -l) адр."; exit 0; fi
  mkdir -p "$SCAN_CACHE" || fail_save "не создался каталог кэша списков"
  staged_cache=$(mktemp "$SCAN_CACHE/.new.XXXXXXXX") || fail_save "не создался временный файл для blocklist.de"
  if ! cat "$TMP/bl_new" > "$staged_cache" || ! mv -fT "$staged_cache" "$BL_CACHE"; then
    rm -f -- "$staged_cache"
    fail_save "не сохранился кэш blocklist.de"
  fi
  echo "blocklist.de SSH обновлён: $(cat "$TMP/bl4" "$TMP/bl6" | wc -l) адр."
  schedule_blocklist; exit 0
fi

# fetch_asn ASN НАЗНАЧЕНИЕ
# Сначала RIPEstat, затем ежедневный снимок ipverse (обычные файлы на GitHub).
# Код 0 — ответ получен (пустой файл значит, что у ASN нет анонсов),
# код 1 — не ответил ни один источник.
RIPE_DOWN=0; SRC_RIPE=0; SRC_IPVERSE=0
fetch_asn() {
  local asn=$1 destination=$2 number=${1#AS} reason base
  export FW_WIDE_LABEL="$asn"
  # Если RIPEstat не ответил, остальные ASN этого запуска сразу идут в запасной источник.
  if [ "$RIPE_DOWN" = 0 ]; then
    if dl "$MAX_LIST_BYTES" "$TMP/asn.json" --proto '=https' --connect-timeout 4 --max-time 10 --retry 1 --retry-delay 1 "https://stat.ripe.net/data/announced-prefixes/data.json?resource=$asn"; then
      if reason=$(asn_prefixes "$asn" "$TMP/asn.json" "$destination" 2>&1) \
         && reason=$(normalize_scanners "$destination" "$destination.n" "$MIN_PREFIX4" "$MIN_PREFIX6" 2>&1) \
         && mv -f -- "$destination.n" "$destination"; then
        SRC_RIPE=$((SRC_RIPE+1))
        return 0
      fi
      rm -f -- "$destination" "$destination.n"
      note "WARN: ответ RIPEstat по $asn отклонён: $reason"
    else
      RIPE_DOWN=1
      note "WARN: RIPEstat недоступен, перехожу на резервный источник (ipverse)"
    fi
  fi
  for base in \
    "https://raw.githubusercontent.com/ipverse/as-ip-blocks/master/as/$number" \
    "https://cdn.jsdelivr.net/gh/ipverse/as-ip-blocks@master/as/$number"; do
    dl "$MAX_LIST_BYTES" "$TMP/asn_alt" -L --proto '=https' --proto-redir '=https' --connect-timeout 4 --max-time 10 "$base/ipv4-aggregated.txt" || continue
    dl "$MAX_LIST_BYTES" "$TMP/asn_alt6" -L --proto '=https' --proto-redir '=https' --connect-timeout 4 --max-time 10 "$base/ipv6-aggregated.txt" || continue
    cat "$TMP/asn_alt6" >> "$TMP/asn_alt"
    if reason=$(normalize_scanners "$TMP/asn_alt" "$destination" "$MIN_PREFIX4" "$MIN_PREFIX6" 2>&1) && [ -s "$destination" ]; then
      SRC_IPVERSE=$((SRC_IPVERSE+1))
      echo "Запасной источник для $asn: ipverse"
      return 0
    fi
    rm -f -- "$destination"
    note "WARN: данные ipverse по $asn отклонены: ${reason:-пусто}"
  done
  return 1
}

# Если часть данных не получена, обновление повторяется через 15 минут,
# но не больше четырёх раз за сутки, чтобы мёртвый источник не крутил его вечно.
schedule_retry() {
  local today count=0 stamp
  [ "$DRY" = 0 ] || return 0
  command -v systemd-run >/dev/null || return 0
  today=$(date +%F)
  if read -r stamp count 2>/dev/null < "$DIR/.retry" && [ "$stamp" = "$today" ] && [[ "$count" =~ ^[0-9]+$ ]]; then :; else count=0; fi
  [ "$count" -lt 4 ] || { note "WARN: повторы на сегодня исчерпаны, следующий запуск по таймеру"; return 0; }
  if systemd-run --quiet --collect --unit=fw-update-retry --on-active=15min /bin/systemctl start fw-update.service 2>/dev/null; then
    printf '%s %s\n' "$today" "$((count+1))" > "$DIR/.retry"
    echo "Повтор обновления назначен через 15 минут."
  fi
}

# unpack_geoip ФАЙЛ_DAT КАТЕГОРИЯ НАЗНАЧЕНИЕ
# Разбирает geoip.dat (protobuf GeoIPList) без сторонних утилит.
unpack_geoip() {
  python3 -I - "$1" "$2" "$3" <<'PY'
import signal; signal.getsignal(signal.SIGINT) is signal.SIG_IGN or signal.signal(signal.SIGINT, signal.SIG_DFL)
import ipaddress
from pathlib import Path
import sys


def varint(data, position):
    value = shift = 0
    while True:
        byte = data[position]
        position += 1
        value |= (byte & 0x7F) << shift
        shift += 7
        if byte < 0x80:
            return value, position


def fields(data):
    position, size = 0, len(data)
    while position < size:
        key, position = varint(data, position)
        number, kind = key >> 3, key & 7
        if kind == 0:
            value, position = varint(data, position)
        elif kind == 2:
            length, position = varint(data, position)
            value = data[position:position + length]
            position += length
            if len(value) != length:
                raise ValueError("файл обрезан")
        elif kind in (1, 5):
            width = 8 if kind == 1 else 4
            value = data[position:position + width]
            position += width
        else:
            raise ValueError("это не geoip.dat")
        yield number, kind, value
    if position != size:
        raise ValueError("файл обрезан")


def unpack(path, tag):
    networks, found = [], False
    for number, kind, entry in fields(memoryview(Path(path).read_bytes())):
        if number != 1 or kind != 2:
            continue
        code, cidrs = "", []
        for inner, inner_kind, value in fields(entry):
            if inner == 1 and inner_kind == 2:
                code = bytes(value).decode("utf-8")
            elif inner == 2 and inner_kind == 2:
                cidrs.append(value)
        if code.lower() != tag.lower():
            continue
        found = True
        for cidr in cidrs:
            address, prefix = b"", 0
            for inner, inner_kind, value in fields(cidr):
                if inner == 1 and inner_kind == 2:
                    address = bytes(value)
                elif inner == 2 and inner_kind == 0:
                    prefix = value
            if len(address) not in (4, 16):
                raise ValueError("адрес неожиданной длины")
            networks.append(ipaddress.ip_network((address, prefix), strict=False))
    if not found:
        raise ValueError(f"в файле нет категории {tag}")
    return networks


try:
    result = unpack(sys.argv[1], sys.argv[2])
    Path(sys.argv[3]).write_text("".join(f"{network}\n" for network in result), encoding="utf-8")
except (OSError, IndexError, ValueError, UnicodeDecodeError) as error:
    sys.exit(str(error) or "не удалось разобрать геобазу")
PY
}

FETCH_REJECTED=0
fetch_scanner_file() {
  local spec=$1 destination=$2 url reason
  export FW_WIDE_LABEL="${3:-${spec##*/}}"
  local urls=() gist_rest
  if [[ "$spec" == gist:* ]]; then
    # gist:владелец/id/файл → последняя версия файла; зеркал у gist нет
    gist_rest=${spec#gist:}
    urls=("https://gist.githubusercontent.com/${gist_rest%/*}/raw/${gist_rest##*/}")
  else
    urls=("https://raw.githubusercontent.com/${spec%%@*}/${spec#*@}" "https://cdn.jsdelivr.net/gh/$spec" "https://fastly.jsdelivr.net/gh/$spec")
  fi
  for url in "${urls[@]}"; do
    if ! DL_WHAT="$FW_WIDE_LABEL" dl "$MAX_LIST_BYTES" "$TMP/one" -L --proto '=https' --proto-redir '=https' --connect-timeout 4 --max-time 10 "$url"; then
      [ "${DL_REJECTED:-0}" = 0 ] || FETCH_REJECTED=1
      continue
    fi
    if ! reason=$(normalize_scanners "$TMP/one" "$destination" "$MIN_PREFIX4" "$MIN_PREFIX6" 2>&1); then
      note "WARN: ${spec##*/} с ${url#https://} отклонён: $reason"
      FETCH_REJECTED=1
      continue
    fi
    if [ ! -s "$destination" ]; then
      if grep -q '[^[:space:]]' "$TMP/one" 2>/dev/null; then
        FETCH_REJECTED=1; FETCH_FILTERED=1
        note "WARN: ${spec##*/}: после проверки не осталось ни одной сети (частные, особые и слишком широкие сети ждут подтверждения)"
      fi
      continue
    fi
    case "$url" in
      https://raw.githubusercontent.com/*|https://gist.githubusercontent.com/*) ;;
      *) printf 'Зеркало для %s: %s\n' "${spec##*/}" "${url#https://}" ;;
    esac
    return 0
  done
  return 1
}

# 1. RU из zkeen-ip
# Основной адрес и зеркала: тот же файл лежит в репозитории zkeen-ip.
# Адрес подходит, только если файл скачался, разобрался и список не подозрительно мал.
geo_ok=0
for url in "$ZKEEN_URL" $ZKEEN_MIRRORS; do
  if ! dl "$MAX_GEO_BYTES" "$TMP/geo.dat" -L --proto '=https' --proto-redir '=https' --connect-timeout 8 --max-time 60 "$url"; then
    note "Геобаза не скачалась с ${url#https://}, пробую следующий адрес"
    continue
  fi
  if ! reason=$(unpack_geoip "$TMP/geo.dat" "$GEO_TAG" "$TMP/ru_raw" 2>&1); then
    note "WARN: геобаза с ${url#https://} не разобрана: $reason"
    continue
  fi
  split "$TMP/ru_raw" "$TMP/ru4" "$TMP/ru6"
  n=$(wc -l < "$TMP/ru4")
  if [ "$n" -lt "$MIN_RU" ] || [ ! -s "$TMP/ru6" ]; then
    note "WARN: геобаза с ${url#https://} неполная: IPv4 $n (нужно от $MIN_RU), IPv6 $(wc -l < "$TMP/ru6")"
    continue
  fi
  if ! reason=$(python3 -I - "$TMP/ru4" "$TMP/ru6" <<'PY'
import signal; signal.getsignal(signal.SIGINT) is signal.SIG_IGN or signal.signal(signal.SIGINT, signal.SIG_DFL)
import ipaddress
from pathlib import Path
import sys
LIMITS = {4: 8, 6: 16}  # самая широкая допустимая сеть: IPv4 не шире /8, IPv6 не шире /16
for name in sys.argv[1:]:
    for line in Path(name).read_text().splitlines():
        network = ipaddress.ip_network(line, strict=False)
        if network.prefixlen < LIMITS[network.version]:
            sys.exit(f"содержит слишком широкую сеть {network}")
PY
  ); then
    note "WARN: геобаза с ${url#https://} отклонена: $reason"
    continue
  fi
  [ "$url" = "$ZKEEN_URL" ] || echo "Зеркало для геобазы: ${url#https://}"
  geo_ok=1
  break
done
if [ "$geo_ok" = 0 ]; then
  schedule_retry
  fail_keep "геобаза недоступна ни по одному адресу"
fi

# Проверяем число RU v4 относительно последнего успешного применения.
if [ -s "$DIR/geo.count" ]; then
  previous=$(cat "$DIR/geo.count")
  [[ "$previous" =~ ^[0-9]+$ ]] && [ "$previous" -gt 0 ] || fail_keep "geo.count повреждён"
  python3 -I - "$n" "$previous" "$MAX_GROWTH" "$MIN_KEEP" <<'PY' || fail_keep "аномальное изменение числа RU IPv4 в геобазе ($previous → $n)"
import signal; signal.getsignal(signal.SIGINT) is signal.SIG_IGN or signal.signal(signal.SIGINT, signal.SIG_DFL)
import sys
current, previous, growth, keep = map(float, sys.argv[1:])
sys.exit(0 if keep * previous <= current <= growth * previous else 1)
PY
fi

# То же по числу адресов: список с прежним числом строк, но другим охватом (весь IPv4 или одиночные адреса) проходил по счётчику строк.
if ! addrs=$(python3 -I - "$TMP/ru4" <<'PY'
import signal; signal.getsignal(signal.SIGINT) is signal.SIG_IGN or signal.signal(signal.SIGINT, signal.SIG_DFL)
import ipaddress
from pathlib import Path
import sys
print(sum(ipaddress.ip_network(line, strict=False).num_addresses
          for line in Path(sys.argv[1]).read_text().splitlines() if line.strip()))
PY
); then
  fail_keep "не удалось посчитать адреса геобазы"
fi
if [ -s "$DIR/geo.addrs" ]; then
  previous_addrs=$(cat "$DIR/geo.addrs")
  if [[ "$previous_addrs" =~ ^[0-9]{1,12}$ ]] && [ "$previous_addrs" -gt 0 ]; then
    python3 -I - "$addrs" "$previous_addrs" "$MAX_GROWTH" "$MIN_KEEP" <<'PY' || fail_keep "аномальное изменение числа адресов RU IPv4 в геобазе ($previous_addrs → $addrs)"
import signal; signal.getsignal(signal.SIGINT) is signal.SIG_IGN or signal.signal(signal.SIGINT, signal.SIG_DFL)
import sys
current, previous, growth, keep = map(float, sys.argv[1:])
sys.exit(0 if keep * previous <= current <= growth * previous else 1)
PY
  else
    note "WARN: geo.addrs повреждён, сравнение по адресам пропущено до следующего применения"
  fi
fi

# 2. Сканеры: списки + ASN + extra
: > "$TMP/scan_raw"; ok=0; cached=0; missing=0
# Источник без свежих данных и без кэша пропускается с предупреждением:
# геофильтр и остальные списки важнее, чем одна недоступная ссылка.
mkdir "$TMP/scanner" "$TMP/asn" "$TMP/cached" || fail_keep "не удалось создать временный каталог списков"
for index in "${!SCAN_FILES[@]}"; do
  spec=${SCAN_FILES[$index]}
  name=${SCAN_NAMES[$index]}
  label=$name
  case "$name" in custom_*) label=$spec ;; esac
  fresh="$TMP/scanner/$name"
  src_reports_reset
  export FW_WIDE_REPORT="$TMP/src.wide" FW_PRIVATE_REPORT="$TMP/src.private" FW_CONFLICT_REPORT="$TMP/src.conflict"
  FETCH_REJECTED=0; FETCH_FILTERED=0; CACHE_REJECTED=0; got=0
  fetch_scanner_file "$spec" "$fresh" "$label" && got=1
  if [ "$got" = 1 ] && ! growth_ok "$fresh" "$SCAN_CACHE/$name" "$label"; then got=0; FETCH_REJECTED=1; fi
  if [ "$got" = 1 ] || [ "$FETCH_FILTERED" = 1 ]; then src_reports_commit; else src_reports_reset; fi
  why="недоступен или пуст"
  [ "$FETCH_REJECTED" = 0 ] || why="отклонён (причина выше)"
  nocache="кэша нет"
  if [ "$got" = 1 ]; then
    source_list="$fresh"
    ok=$((ok+1))
  elif cache_fresh "$SCAN_CACHE/$name" && cache_valid "$SCAN_CACHE/$name" "$label" \
       && cache_filtered "$label" "$SCAN_CACHE/$name" "$TMP/cached/$name"; then
    source_list="$TMP/cached/$name"
    cached=$((cached+1))
    src_reports_commit
    note "WARN: источник $label $why, использую кэш"
  else
    missing=$((missing+1))
    [ "$CACHE_REJECTED" = 0 ] || nocache="кэш отклонён (причина выше)"
    note "WARN: источник $label $why и $nocache — в этот раз без него"
    continue
  fi
  debom "$source_list" >> "$TMP/scan_raw" || fail_keep "не прочитался список $name"
  printf '\n' >> "$TMP/scan_raw"
done
asn_total=0; asn_cached=0; asn_missing=0
src_reports_reset
for asn in $(clean "$DIR/asn.txt"); do
  asn=${asn^^}
  [[ "$asn" =~ ^(AS)?[0-9]{1,10}$ ]] || fail_keep "некорректная запись в asn.txt: $asn"
  asn="AS${asn#AS}"
  asn_total=$((asn_total+1))
  asn_cache="$DIR/asn_$asn.cache"
  fresh="$TMP/asn/$asn"
  answered=0
  ripe_before=$SRC_RIPE; ipverse_before=$SRC_IPVERSE
  src_reports_reset
  export FW_WIDE_REPORT="$TMP/src.wide" FW_PRIVATE_REPORT="$TMP/src.private" FW_CONFLICT_REPORT="$TMP/src.conflict"
  CACHE_REJECTED=0
  fetch_asn "$asn" "$fresh" && answered=1
  asn_anomaly=0
  if [ -s "$fresh" ] && ! growth_ok "$fresh" "$asn_cache" "$asn"; then
    asn_anomaly=1
    if [ "$SRC_RIPE" -gt "$ripe_before" ]; then SRC_RIPE=$((SRC_RIPE-1))
    elif [ "$SRC_IPVERSE" -gt "$ipverse_before" ]; then SRC_IPVERSE=$((SRC_IPVERSE-1)); fi
  fi
  if [ -s "$fresh" ]; then src_reports_commit; else src_reports_reset; fi
  if [ -s "$fresh" ]; then
    asn_source="$fresh"
  elif cache_fresh "$asn_cache" && cache_valid "$asn_cache" "$asn" \
       && cache_filtered "$asn" "$asn_cache" "$TMP/cached/$asn"; then
    asn_source="$TMP/cached/$asn"
    src_reports_commit
    asn_cached=$((asn_cached+1))
    if [ "$asn_anomaly" = 1 ]; then
      :  # причину («аномальный размер списка») уже записал growth_ok
    elif [ "$answered" = 1 ]; then
      note "WARN: у $asn сейчас нет анонсов, использую кэш"
    else
      note "WARN: для $asn использую кэш"
    fi
  elif [ "$answered" = 1 ]; then
    note "WARN: у $asn нет анонсов и кэша нет — по нему ничего не блокируется"
    continue
  else
    missing=$((missing+1)); asn_missing=$((asn_missing+1))
    if [ "$CACHE_REJECTED" = 0 ]; then note "WARN: нет данных по $asn и кэша нет — в этот раз без него"
    else note "WARN: нет данных по $asn, кэш отклонён (причина выше) — в этот раз без него"; fi
    continue
  fi
  debom "$asn_source" >> "$TMP/scan_raw" || fail_keep "не прочитался список $asn"
  printf '\n' >> "$TMP/scan_raw"
done
export FW_WIDE_REPORT="$TMP/wide" FW_PRIVATE_REPORT="$TMP/private" FW_CONFLICT_REPORT="$TMP/conflict"
if [ "$asn_total" -gt 0 ]; then
  # Итог по ASN: что получено и откуда. Всё, кроме «все от RIPEstat», попадает и в журнал ошибок.
  asn_fresh=$((SRC_RIPE+SRC_IPVERSE)); asn_warn=1
  if [ "$SRC_RIPE" -eq "$asn_total" ]; then
    asn_line="ASN: все $asn_total получены от RIPEstat"; asn_warn=0
  elif [ "$RIPE_DOWN" = 1 ] && [ "$SRC_IPVERSE" -eq "$asn_total" ]; then
    asn_line="ASN: RIPEstat недоступен — все $asn_total получены из резервного источника (ipverse)"
  elif [ "$RIPE_DOWN" = 1 ] && [ "$asn_fresh" -eq 0 ] && [ "$asn_cached" -eq "$asn_total" ]; then
    asn_line="ASN: RIPEstat и ipverse недоступны — взято из сохранённого кэша ($asn_cached), данные могут быть устаревшими"
  elif [ "$RIPE_DOWN" = 1 ] && [ "$asn_fresh" -eq 0 ] && [ "$asn_missing" -eq "$asn_total" ]; then
    asn_line="ASN: ни RIPEstat, ни ipverse не ответили, кэша нет — подсети этих ASN в правила не вошли"
  elif [ "$RIPE_DOWN" = 1 ]; then
    asn_line="ASN: RIPEstat недоступен — ipverse $SRC_IPVERSE, кэш $asn_cached, не получено $asn_missing"
  else
    asn_line="ASN: RIPEstat $SRC_RIPE, ipverse $SRC_IPVERSE, кэш $asn_cached, не получено $asn_missing"
  fi
  echo "$asn_line"
  if [ "$asn_warn" = 1 ]; then logline "WARN: $asn_line"; fi
fi
if { [ -e "$DIR/extra.txt" ] || [ -L "$DIR/extra.txt" ]; } && [ ! -f "$DIR/extra.txt" ]; then
  note "WARN: extra.txt не обычный файл (каталог или битая ссылка): ручные блокировки не применены"
fi
if [ -f "$DIR/extra.txt" ]; then split_addrs "$DIR/extra.txt" "$TMP/extra_chk4" "$TMP/extra_chk6" extra.txt 0; fi
if [ -f "$DIR/extra.txt" ]; then
  cat "$TMP/extra_chk4" "$TMP/extra_chk6" > "$TMP/extra_raw"
  if ! FW_WIDE_LABEL="extra.txt" normalize_scanners "$TMP/extra_raw" "$TMP/extra_norm" "$MIN_PREFIX4" "$MIN_PREFIX6" 2> "$TMP/norm.err"; then
    fail_keep "extra.txt некорректен: $(head -c 300 "$TMP/norm.err" 2>/dev/null)"
  fi
  [ ! -s "$TMP/norm.err" ] || cat "$TMP/norm.err" >&2
  cat "$TMP/extra_norm" >> "$TMP/scan_raw"
fi
if ! FW_CUT4="$MIN_PREFIX4" FW_CUT6="$MIN_PREFIX6" FW_FINAL_PASS=1 normalize_scanners "$TMP/scan_raw" "$TMP/scan_normalized" 2> "$TMP/norm.err"; then
  fail_keep "список сканеров некорректен: $(head -c 300 "$TMP/norm.err" 2>/dev/null)"
fi
[ ! -s "$TMP/norm.err" ] || cat "$TMP/norm.err" >&2
# DDNS: DDNS-адреса из trusted*.txt превращаются в IP. Ответ принимается только из глобальных адресов,
# не больше 8 на DDNS-адрес; при сбое DNS берётся кэш не старше DDNS_CACHE_HOURS часов.
DDNS_CACHE_HOURS="${DDNS_CACHE_HOURS:-72}"
ddns_resolve() {
  local names="$TMP/ddns_names" out
  debom "$DIR/trusted.txt" "$DIR/trusted.local.txt" 2>/dev/null > "$names"
  : > "$TMP/ddns_ips"
  grep -qE '[A-Za-z]' "$names" || return 0
  if ! out=$(timeout 60 python3 -I - "$names" "$DIR/ddns-cache.txt" "$TMP/ddns_ips" "$DRY" "$DDNS_CACHE_HOURS" <<'PY_DDNS'
import signal; signal.getsignal(signal.SIGINT) is signal.SIG_IGN or signal.signal(signal.SIGINT, signal.SIG_DFL)
import ipaddress
import re
import socket
import sys
import threading
import time
from pathlib import Path

names_file, cache_file, out_file, dry, max_hours = sys.argv[1:6]
max_age = int(max_hours) * 3600
NAME = re.compile(r"^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
MAX_ADDRESSES = 8
now = int(time.time())

names = []
for line in Path(names_file).read_text(encoding="utf-8", errors="replace").splitlines():
    value = "".join(line.partition("#")[0].split()).lower()
    if not value:
        continue
    try:
        ipaddress.ip_network(value)
        continue
    except ValueError:
        pass
    if NAME.match(value) and value not in names:
        names.append(value)

cache = {}
try:
    for line in Path(cache_file).read_text(encoding="utf-8").splitlines():
        name, address, stamp = line.split()
        cache.setdefault(name, []).append((address, int(stamp)))
except (OSError, ValueError):
    cache = {}


def resolve(name):
    result = []

    def work():
        try:
            for item in socket.getaddrinfo(name, None, proto=socket.IPPROTO_TCP):
                result.append(item[4][0])
        except (OSError, UnicodeError):
            pass

    worker = threading.Thread(target=work, daemon=True)
    worker.start()
    worker.join(8)
    return list(result)


new_cache = {}
addresses = []
for name in names:
    found = []
    for text in resolve(name):
        try:
            address = ipaddress.ip_address(text.split("%")[0])
        except ValueError:
            continue
        if address.is_global and not address.is_multicast and str(address) not in found:
            found.append(str(address))
    if found and len(found) <= MAX_ADDRESSES:
        new_cache[name] = [(address, now) for address in found]
        addresses.extend(found)
        continue
    reason = "ответ пустой или без глобальных адресов" if not found else f"слишком много адресов ({len(found)})"
    kept = [(address, stamp) for address, stamp in cache.get(name, []) if -3600 <= now - stamp <= max_age]
    if kept:
        new_cache[name] = kept
        addresses.extend(address for address, _ in kept)
        print(f"WARN: DDNS-адрес {name}: {reason}, использую прежние IP из кэша")
    else:
        print(f"WARN: DDNS-адрес {name}: {reason}, IP нет — в правила не попал")

Path(out_file).write_text("".join(address + "\n" for address in dict.fromkeys(addresses)), encoding="utf-8")
if dry != "1":
    try:
        Path(cache_file).write_text("".join(f"{name} {address} {stamp}\n"
                                            for name, items in new_cache.items() for address, stamp in items),
                                    encoding="utf-8")
    except OSError:
        print("WARN: не записался кэш DDNS-адресов")
PY_DDNS
  ); then
    note "WARN: не удалось разрешить DDNS-адреса из trusted, использую только обычные адреса"
    : > "$TMP/ddns_ips"
    return 0
  fi
  [ -z "$out" ] || while IFS= read -r line; do note "$line"; done <<< "$out"
}
ddns_resolve
# Исключить из внешних блокировок сети, которые затрагивают доверенные или LAN.
printf '%s\n' "$(unispace "$LAN_ALLOW")" | tr ' ,\t' '\n\n\n' > "$TMP/lan_raw"
debom "$DIR/trusted.txt" "$DIR/trusted.local.txt" "$TMP/ddns_ips" 2>/dev/null > "$TMP/tr_raw"
split_addrs "$TMP/tr_raw" "$TMP/tr4" "$TMP/tr6" "trusted.txt и trusted.local.txt" 1 4 7
split_addrs "$TMP/lan_raw" "$TMP/lan4" "$TMP/lan6" LAN_ALLOW 0 4 7
cat "$TMP/tr4" "$TMP/tr6" "$TMP/lan4" "$TMP/lan6" > "$TMP/protected_raw"
if ! removed=$(python3 -I - "$TMP/scan_normalized" "$TMP/protected_raw" 2>"$TMP/overlap.err" <<'PY'
import signal; signal.getsignal(signal.SIGINT) is signal.SIG_IGN or signal.signal(signal.SIGINT, signal.SIG_DFL)
import ipaddress
from pathlib import Path
import re
import sys
blocked, protected = map(Path, sys.argv[1:])
# DDNS-имя из trusted*.txt здесь пропускается: его IP уже добавлены строками из ddns_ips.
# Любая другая строка, не похожая на адрес, по-прежнему останавливает обновление.
HOST = re.compile(r"^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
try:
    allowed = []
    for line in protected.read_text(encoding="utf-8", errors="replace").splitlines():
        value = line.partition('#')[0].strip()
        if not value or HOST.match(value.lower()):
            continue
        try:
            net = ipaddress.ip_network(value)
        except ValueError:
            raise ValueError(f"в trusted.txt или trusted.local.txt строка «{value[:80]}» не похожа на адрес, подсеть или DDNS-имя")
        if net.version == 6 and net.network_address.ipv4_mapped is not None:
            if '/' in value:
                raise ValueError(f"{value}: запиши адрес в обычном виде IPv4, без ::ffff:")
            net = ipaddress.ip_network(str(net.network_address.ipv4_mapped))
        if net.prefixlen < (4 if net.version == 4 else 7):
            raise ValueError(f"слишком широкая сеть в trusted/LAN_ALLOW: {value}")
        allowed.append(net)
    guards = list(allowed)
    changed = 0
    examples = []
    kept = {4: [], 6: []}
    for line in blocked.read_text().splitlines():
        network = ipaddress.ip_network(line)
        pieces = [network]
        for guard in guards:
            if guard.version != network.version:
                continue
            rest = []
            for piece in pieces:
                if not piece.overlaps(guard):
                    rest.append(piece)
                elif not piece.subnet_of(guard):
                    rest.extend(piece.address_exclude(guard))
            pieces = rest
        if pieces != [network]:
            changed += 1
            if len(examples) < 3:
                examples.append(str(network))
        kept[network.version].extend(pieces)
    out = []
    for version in (4, 6):
        for net in ipaddress.collapse_addresses(kept[version]):
            out.append(str(net.network_address) if net.prefixlen == net.max_prefixlen else str(net))
    blocked.write_text(''.join(line + '\n' for line in out))
    print(changed, ','.join(examples) or '-')
except (OSError, ValueError) as error:
    sys.exit(str(error))
PY
); then fail_keep "не удалось проверить пересечения списков: $(head -c 300 "$TMP/overlap.err" 2>/dev/null)"; fi
read -r removed overlap_examples <<< "$removed"
[ "$removed" -eq 0 ] || note "INFO: из списков сканеров удалено или обрезано сетей, пересекающихся с trusted/LAN_ALLOW: $removed (например $overlap_examples)"
split "$TMP/scan_normalized" "$TMP/sc4" "$TMP/sc6"

# 3. Trusted и LAN_ALLOW разобраны выше, до проверки пересечений

# 4. API-доступ
printf '%s\n' "$(unispace "$API_ALLOW")" | tr ' ,\t' '\n\n\n' > "$TMP/api_raw"
split_addrs "$TMP/api_raw" "$TMP/ap4" "$TMP/ap6" API_ALLOW 0 4 7
if [ -n "$API_PORTS" ] && [ ! -s "$TMP/ap4" ] && [ ! -s "$TMP/ap6" ]; then
  fail_keep "API_PORTS задан, а API_ALLOW пустой — так закрылся бы доступ панели"
fi

# SSH-порт под геофильтром: туда пускают только Россию и доверенные адреса, и это легко сделать по ошибке.
ssh_ports_now=$(timeout 5 sshd -T 2>/dev/null | awk 'tolower($1)=="port" {print $2}')
[ -n "$ssh_ports_now" ] || ssh_ports_now=$(awk 'tolower($1)=="port" && $2 ~ /^[0-9]+$/ {print $2}' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null)
[ -n "$ssh_ports_now" ] || ssh_ports_now=22
# port_listed ПОРТ СПИСОК: порт входит в список (через пробел или запятую, допускаются диапазоны 20-30).
# port_num ПОРТ: номер порта по записи «22», «0022», «0x16» или имени из /etc/services («ssh»); для непонятной записи ничего не печатает.
port_num() {
  local token=$1 value
  if [[ "$token" =~ ^[0-9]{1,5}$ ]]; then echo $((10#$token))
  elif [[ "$token" =~ ^0[xX][0-9a-fA-F]{1,4}$ ]]; then echo $((token))
  elif [[ "$token" =~ ^[A-Za-z][A-Za-z0-9_.+-]*$ ]]; then
    value=$({ getent services "$token/tcp" || getent services "$token"; } 2>/dev/null | awk 'NF { split($2, a, "/"); print a[1]; exit }')
    if [[ "$value" =~ ^[0-9]+$ ]]; then echo "$value"; fi
  fi
  return 0
}
port_listed() {
  local port token low high whole_port
  local -a tokens
  port=$(port_num "$1")
  [[ "$port" =~ ^[0-9]+$ ]] || return 1
  IFS=' ,' read -r -a tokens <<< "${2//[$'\t\r\n']/ }"
  for token in ${tokens[@]+"${tokens[@]}"}; do
    whole_port=$(port_num "$token")
    if [[ ! "$whole_port" =~ ^[0-9]+$ && "$token" =~ ^([^-]+)-([^-]+)$ ]]; then
      low=$(port_num "${BASH_REMATCH[1]}"); high=$(port_num "${BASH_REMATCH[2]}")
      if [[ "$low" =~ ^[0-9]+$ && "$high" =~ ^[0-9]+$ ]] && [ "$port" -ge "$low" ] && [ "$port" -le "$high" ]; then return 0; fi
    else
      low=$(port_num "$token")
      if [[ "$low" =~ ^[0-9]+$ ]] && [ "$low" -eq "$port" ]; then return 0; fi
    fi
  done
  return 1
}
# norm_ports ИМЯ: приводит список портов в переменной к виду «22 443 8000-8100» (десятичные числа, диапазоны), иначе останавливает обновление.
norm_ports() {
  local name=$1 raw=${!1} token low high out="" part bad="" whole_port
  local -a tokens
  [ -n "$raw" ] || return 0
  raw=$(unispace "$raw"); raw=${raw//[$'\t\r\n']/ }
  case "$raw" in
    *[!0-9A-Za-z\ ,._+-]*) fail_keep "в $name есть недопустимые символы (кавычки, «/» и т. п.): пишите порты через пробел десятичными числами, например «443 8443»" ;;
  esac
  IFS=' ,' read -r -a tokens <<< "$raw"
  for token in ${tokens[@]+"${tokens[@]}"}; do
    whole_port=$(port_num "$token")
    if [[ ! "$whole_port" =~ ^[0-9]+$ && "$token" =~ ^([^-]+)-([^-]+)$ ]]; then low=${BASH_REMATCH[1]}; high=${BASH_REMATCH[2]}; else low=$token; high=""; fi
    for part in "$low" $high; do
      if [[ "$part" =~ ^0[0-9]+$ ]]; then bad="запись «$part» с нулём в начале nft прочитает как восьмеричное число"; fi
    done
    [ -z "$bad" ] || fail_keep "$name: $bad; пишите порты десятичными числами без нулей в начале"
    low=$(port_num "$low"); [[ "$low" =~ ^[0-9]+$ ]] || fail_keep "$name: не понял запись «${token:0:40}»; пишите порты десятичными числами"
    if [ -n "$high" ]; then
      high=$(port_num "$high"); [[ "$high" =~ ^[0-9]+$ ]] || fail_keep "$name: не понял запись «${token:0:40}»; пишите порты десятичными числами"
      [ "$low" -le "$high" ] || fail_keep "$name: диапазон «${token:0:40}» задан наоборот: начало больше конца"
      [ "$low" -ge 1 ] && [ "$high" -le 65535 ] || fail_keep "$name: диапазон «${token:0:40}» вне 1–65535"
      out="$out $low-$high"
    else
      [ "$low" -ge 1 ] && [ "$low" -le 65535 ] || fail_keep "$name: порт «${token:0:40}» вне 1–65535"
      out="$out $low"
    fi
  done
  [ -n "$out" ] || fail_keep "в $name нет ни одного порта"
  printf -v "$name" '%s' "${out# }"
}
norm_ports GEO_PORTS
norm_ports API_PORTS
for ssh_port in $ssh_ports_now; do
  if port_listed "$ssh_port" "$GEO_PORTS"; then
    note "WARN: порт SSH $ssh_port входит в GEO_PORTS — вход по SSH будет только из России и с доверенных адресов; если так не задумано, уберите порт из GEO_PORTS"
  fi
  if port_listed "$ssh_port" "$API_PORTS"; then
    fail_keep "порт SSH $ssh_port входит в API_PORTS: вход по SSH останется только адресам из API_ALLOW, а доверенные адреса вне него потеряют доступ. Уберите порт SSH из API_PORTS"
  fi
done

# 5. Сборка nft
set_def() { echo "  set $1 { type $2; flags interval; auto-merge;"; [ -s "$3" ] && echo "    elements = { $(paste -sd, "$3") }"; echo "  }"; }
P="{ $(echo $GEO_PORTS | tr ' ' ',') }"
# Статистика «Кто стучится»: наборы со счётчиками по паре «адрес + порт».
# stat_elements: из вывода `nft list set` берёт записи для переноса. У разных версий nft между
# счётчиком и сроком может стоять «timeout 7d»; в перенос оно не нужно (срок задаёт сам набор).
stat_elements() {
  grep -oE '[0-9a-fA-F:.]+ \. [0-9]+ counter packets [0-9]+ bytes [0-9]+( timeout [0-9a-z]+)? expires [0-9a-z]+' \
    | sed -E 's/ timeout [0-9a-z]+//' | head -n 65536
}
stat_set() {
  echo "  set $1 { type $2 . inet_service; size 65536; flags dynamic,timeout; timeout 7d; counter;"
  [ -s "$TMP/stats.$1" ] && echo "    elements = { $(paste -sd, "$TMP/stats.$1") }"
  echo "  }"
}
# Порты SSH: из sshd -T (действующая настройка), иначе из sshd_config, иначе 22.
ssh_ports_detect() {
  local found
  found=$(timeout 5 sshd -T 2>/dev/null | awk 'tolower($1) == "port" && $2 ~ /^[0-9]+$/ { print $2 }' | sort -un | tr '\n' ' ')
  [ -n "$found" ] || found=$(awk 'tolower($1) == "port" && $2 ~ /^[0-9]+$/ { print $2 }' /etc/ssh/sshd_config 2>/dev/null | sort -un | tr '\n' ' ')
  echo "${found:-22}"
}
BL_RULES=0; BL_FRESH=0
if [ "$BLOCKLIST_SSH" = 1 ]; then
  BL_CACHE=$SCAN_CACHE/blocklist_ssh
  BL_PORTS="{ $(echo ${SSH_PORTS:-$(ssh_ports_detect)} | tr ' ' ',') }"
  : > "$TMP/bl"
  if bl_younger_than "$BL_CACHE" "$BLOCKLIST_REFRESH_MIN"; then
    cat "$BL_CACHE" > "$TMP/bl"
  elif fetch_blocklist "$TMP/bl_new" && growth_ok "$TMP/bl_new" "$BL_CACHE" "blocklist.de SSH"; then
    cat "$TMP/bl_new" > "$TMP/bl"; BL_FRESH=1
  elif bl_younger_than "$BL_CACHE" "$BLOCKLIST_MAX_AGE_MIN"; then
    cat "$BL_CACHE" > "$TMP/bl"
    note "WARN: список blocklist.de недоступен или подозрителен, использую кэш"
  else
    note "WARN: список blocklist.de недоступен и свежего кэша нет — в этот раз без него"
  fi
  if [ -s "$TMP/bl" ]; then
    BL_RULES=1
    split "$TMP/bl" "$TMP/bl4" "$TMP/bl6"
  fi
fi
SSH_RULES=0
if [ "$SSH_RATE_LIMIT" -gt 0 ]; then
  SSH_LIST=$(echo ${SSH_PORTS:-$(ssh_ports_detect)})
  SSH_BURST=$(( SSH_RATE_LIMIT / 2 )); [ "$SSH_BURST" -ge 5 ] || SSH_BURST=5
  SP="{ $(echo $SSH_LIST | tr ' ' ',') }"
  SSH_RULES=1
  # Проверка на старом nft: если синтаксис meter не принят, правило не добавляется, остальное работает.
  if ! printf 'add table inet fw_probe\nadd chain inet fw_probe c { type filter hook input priority 0; }\nadd rule inet fw_probe c tcp dport %s ct state new meter p { ip saddr timeout 5m limit rate over 20/minute burst 5 packets } drop\nadd rule inet fw_probe c tcp dport %s ct state new meter q { ip6 saddr & ffff:ffff:ffff:ffff:: timeout 5m limit rate over 20/minute burst 5 packets } drop\n' "$SP" "$SP" | nft -c -f - >/dev/null 2>&1; then
    SSH_RULES=0
    note "WARN: ограничение частоты SSH не применено: эта версия nft не принимает такое правило"
  fi
fi
emit_rules() {
  echo "add table inet fw"
  echo "delete table inet fw"
  echo "table inet fw {"
  set_def tr4 ipv4_addr "$TMP/tr4"; set_def tr6 ipv6_addr "$TMP/tr6"
  set_def lan4 ipv4_addr "$TMP/lan4"; set_def lan6 ipv6_addr "$TMP/lan6"
  set_def sc4 ipv4_addr "$TMP/sc4"; set_def sc6 ipv6_addr "$TMP/sc6"
  set_def ru4 ipv4_addr "$TMP/ru4"; set_def ru6 ipv6_addr "$TMP/ru6"
  set_def ap4 ipv4_addr "$TMP/ap4"; set_def ap6 ipv6_addr "$TMP/ap6"
  if [ "$BL_RULES" = 1 ]; then set_def bl4 ipv4_addr "$TMP/bl4"; set_def bl6 ipv6_addr "$TMP/bl6"; fi
  if [ "$STATS" = 1 ]; then
    stat_set ss4 ipv4_addr; stat_set ss6 ipv6_addr; stat_set sn4 ipv4_addr; stat_set sn6 ipv6_addr
    # Адреса, превысившие лимит SSH: счёт по паре «адрес + порт», как у сканеров (экран «Кто стучится»).
    if [ "$SSH_RULES" = 1 ]; then stat_set sr4 ipv4_addr; stat_set sr6 ipv6_addr; fi
    if [ "$BL_RULES" = 1 ]; then stat_set bs4 ipv4_addr; stat_set bs6 ipv6_addr; fi
  fi
  echo "  chain input {"
  if [ "$HOOK" = prerouting ]; then
    # Для портов, опубликованных из Docker-контейнера в bridge-сети: такой
    # трафик идёт через forward и на хуке input не виден. Здесь порт ещё
    # внешний (до DNAT). Всё, что адресовано не этому серверу, пропускается.
    echo "    type filter hook prerouting priority -150; policy accept;"
    echo "    iif \"lo\" accept"
    echo "    fib daddr type != local accept"
  else
    echo "    type filter hook input priority -10; policy accept;"
    echo "    iif \"lo\" accept"
  fi
  # Ответы на соединения, которые открыл сам сервер (в том числе xray за
  # клиентов), проходят всегда: блокировки ниже касаются только новых входящих.
  echo "    ct state established,related accept"
  if [ -n "$API_PORTS" ]; then
    AP="{ $(echo $API_PORTS | tr ' ' ',') }"
    echo "    tcp dport $AP ip saddr != @ap4 counter drop comment \"api-lock\""
    echo "    tcp dport $AP ip6 saddr != @ap6 counter drop comment \"api-lock\""
    # Сюда доходят только адреса из API_ALLOW: списки сканеров и геофильтр
    # не должны отрезать панель или релей от порта управления.
    echo "    tcp dport $AP accept comment \"api-allow\""
  fi
  echo "    ip saddr @tr4 accept"
  echo "    ip6 saddr @tr6 accept"
  echo "    ip saddr @lan4 accept comment \"LAN_ALLOW\""
  echo "    ip6 saddr @lan6 accept comment \"LAN_ALLOW\""
  if [ "$STATS" = 1 ]; then
    echo "    meta l4proto { tcp, udp } ip saddr @sc4 add @ss4 { ip saddr . th dport }"
    echo "    meta l4proto { tcp, udp } ip6 saddr @sc6 add @ss6 { ip6 saddr . th dport }"
  fi
  echo "    ip saddr @sc4 counter drop comment \"scanners\""
  echo "    ip6 saddr @sc6 counter drop comment \"scanners\""
  if [ "$BL_RULES" = 1 ]; then
    # Только порты SSH. Запись в набор статистики стоит до drop и считает пару «адрес + порт».
    if [ "$STATS" = 1 ]; then
      echo "    tcp dport $BL_PORTS ip saddr @bl4 add @bs4 { ip saddr . tcp dport }"
      echo "    tcp dport $BL_PORTS ip6 saddr @bl6 add @bs6 { ip6 saddr . tcp dport }"
    fi
    echo "    tcp dport $BL_PORTS ip saddr @bl4 counter drop comment \"blocklist-ssh\""
    echo "    tcp dport $BL_PORTS ip6 saddr @bl6 counter drop comment \"blocklist-ssh\""
  fi
  if [ "$SSH_RULES" = 1 ]; then
    # Отбрасывается только избыток: больше SSH_RATE_LIMIT новых подключений в минуту с одного адреса
    # (для IPv6 считается вся сеть /64). Через минуту доступ возвращается сам.
    # Запись в набор статистики стоит после meter, поэтому выполняется только для превысивших лимит.
    if [ "$STATS" = 1 ]; then
      echo "    tcp dport $SP ct state new meter ssh4s { ip saddr timeout 5m limit rate over $SSH_RATE_LIMIT/minute burst $SSH_BURST packets } add @sr4 { ip saddr . tcp dport } comment \"ssh-rate-stat\""
      echo "    tcp dport $SP ct state new meter ssh6s { ip6 saddr & ffff:ffff:ffff:ffff:: timeout 5m limit rate over $SSH_RATE_LIMIT/minute burst $SSH_BURST packets } add @sr6 { ip6 saddr . tcp dport } comment \"ssh-rate-stat\""
    fi
    echo "    tcp dport $SP ct state new meter ssh4 { ip saddr timeout 5m limit rate over $SSH_RATE_LIMIT/minute burst $SSH_BURST packets } counter drop comment \"ssh-rate\""
    echo "    tcp dport $SP ct state new meter ssh6 { ip6 saddr & ffff:ffff:ffff:ffff:: timeout 5m limit rate over $SSH_RATE_LIMIT/minute burst $SSH_BURST packets } counter drop comment \"ssh-rate\""
  fi
  if [ "$STATS" = 1 ]; then
    echo "    meta l4proto { tcp, udp } th dport $P ip saddr != @ru4 add @sn4 { ip saddr . th dport }"
    echo "    meta l4proto { tcp, udp } th dport $P ip6 saddr != @ru6 add @sn6 { ip6 saddr . th dport }"
  fi
  echo "    meta l4proto { tcp, udp } th dport $P ip saddr != @ru4 counter drop comment \"non-RU\""
  echo "    meta l4proto { tcp, udp } th dport $P ip6 saddr != @ru6 counter drop comment \"non-RU\""
  echo "  }"
  echo "}"
}
# Накопленную статистику переносим из действующей таблицы. Если что-то не
# принялось, сначала собираем без перенесённых записей, затем без статистики:
# правила важнее неё и всегда применяются.
STATS=1
for stat in ss4 ss6 sn4 sn6 sr4 sr6 bs4 bs6; do
  : > "$TMP/stats.$stat"
  nft -n list set inet fw "$stat" 2>/dev/null | stat_elements > "$TMP/stats.$stat" || true
done
emit_rules > "$TMP/new.nft"
if ! nft -c -f "$TMP/new.nft" >/dev/null 2>&1; then
  for stat in ss4 ss6 sn4 sn6 sr4 sr6 bs4 bs6; do : > "$TMP/stats.$stat"; done
  emit_rules > "$TMP/new.nft"
  if ! nft -c -f "$TMP/new.nft" >/dev/null 2>&1; then
    STATS=0
    emit_rules > "$TMP/new.nft"
  fi
fi

nft -c -f "$TMP/new.nft" || fail_keep "nft -c не прошёл"
echo "RU v4/v6: $(wc -l < "$TMP/ru4")/$(wc -l < "$TMP/ru6") | сканеры v4/v6: $(wc -l < "$TMP/sc4")/$(wc -l < "$TMP/sc6") | trusted: $(cat "$TMP/tr4" "$TMP/tr6" | wc -l) | API: ${API_PORTS:-off} <- $(cat "$TMP/ap4" "$TMP/ap6" | wc -l) адр. | списков $ok/${#SCAN_FILES[@]} (своих $custom_total) | из кэша $cached | ASN $asn_total, из кэша $asn_cached | без данных $missing"
[ "$SSH_RULES" = 0 ] || echo "SSH: не больше $SSH_RATE_LIMIT новых подключений в минуту с одного адреса (порты: $SSH_LIST)"
[ "$BL_RULES" = 0 ] || echo "blocklist.de SSH: $(cat "$TMP/bl4" "$TMP/bl6" | wc -l) адр. на портах $BL_PORTS"
wide_finish
private_finish
conflict_finish
if [ "$DRY" = 1 ]; then echo "DRY: синтаксис ок, ничего не применено"; verdict "проверка прошла, правила не менялись"; exit 0; fi
nft -f "$TMP/new.nft" || fail_keep "nft не применил новые правила"
APPLIED=1
staged_rules=$(mktemp "$DIR/.fw.nft.XXXXXXXX") || fail_save "не создался временный файл правил"
target=$CACHE; count_target=$DIR/geo.count
if [ "$PENDING" = 1 ]; then target=$DIR/fw.nft.pending; count_target=$DIR/geo.count.pending; fi
if ! cat "$TMP/new.nft" > "$staged_rules" || ! sync "$staged_rules" || ! mv -f "$staged_rules" "$target"; then
  rm -f -- "$staged_rules"
  fail_save "не сохранилась копия правил"
fi
printf '%s\n' "$n" > "$count_target" || fail_save "не сохранилось число RU IPv4"
addrs_target=$DIR/geo.addrs
if [ "$PENDING" = 1 ]; then addrs_target=$DIR/geo.addrs.pending; fi
printf '%s\n' "$addrs" > "$addrs_target" || fail_save "не сохранилось число адресов RU IPv4"
if [ "$ok" -gt 0 ]; then
  mkdir -p "$SCAN_CACHE" || fail_save "не создался каталог кэша списков"
  for fresh in "$TMP/scanner/"*; do
    [ -s "$fresh" ] || continue
    name=${fresh##*/}
    if [ -d "$SCAN_CACHE/$name" ]; then note "WARN: на месте кэша $name лежит каталог, кэш не сохранён (удалите каталог вручную)"; continue; fi
    staged_cache=$(mktemp "$SCAN_CACHE/.new.XXXXXXXX") || fail_save "не создался временный файл для $name"
    if ! cat "$fresh" > "$staged_cache" || ! mv -fT "$staged_cache" "$SCAN_CACHE/$name"; then
      rm -f -- "$staged_cache"
      fail_save "не сохранился кэш $name"
    fi
  done
fi
if [ "$BL_FRESH" = 1 ]; then
  mkdir -p "$SCAN_CACHE" || fail_save "не создался каталог кэша списков"
  staged_cache=$(mktemp "$SCAN_CACHE/.new.XXXXXXXX") || fail_save "не создался временный файл для blocklist.de"
  if ! cat "$TMP/bl" > "$staged_cache" || ! mv -fT "$staged_cache" "$SCAN_CACHE/blocklist_ssh"; then
    rm -f -- "$staged_cache"
    fail_save "не сохранился кэш blocklist.de"
  fi
fi
# Кэш своих списков, убранных из sources.txt, больше не нужен.
for stale in "$SCAN_CACHE"/custom_*; do
  [ -f "$stale" ] || continue
  keep=0
  for name in "${SCAN_NAMES[@]}"; do
    if [ "${stale##*/}" = "$name" ]; then keep=1; break; fi
  done
  [ "$keep" = 1 ] || rm -f -- "$stale"
done
for fresh in "$TMP/asn/"*; do
  [ -s "$fresh" ] || continue
  name=${fresh##*/}
  if [ -d "$DIR/asn_$name.cache" ]; then note "WARN: на месте кэша ASN $name лежит каталог, кэш не сохранён (удалите каталог вручную)"; continue; fi
  staged_cache=$(mktemp "$DIR/.asn-new.XXXXXXXX") || fail_save "не создался временный файл для $name"
  if ! cat "$fresh" > "$staged_cache" || ! mv -fT "$staged_cache" "$DIR/asn_$name.cache"; then
    rm -f -- "$staged_cache"
    fail_save "не сохранился кэш $name"
  fi
done
if [ "$missing" -gt 0 ]; then schedule_retry; else rm -f -- "$DIR/.retry"; fi
schedule_blocklist
echo "OK: применено"
if [ "$PENDING" = 1 ]; then verdict "правила загружены и ждут подтверждения"; else verdict "правила применены"; fi
FW_UPDATER_FILE

cat > "$stage/fw-menu" <<'FW_MENU_FILE'
#!/usr/bin/python3 -I
import concurrent.futures
import contextlib
import io
import datetime
import fcntl
import ipaddress
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import textwrap
import threading


for _python_variable in ("PYTHONPATH", "PYTHONHOME", "PYTHONSTARTUP", "PYTHONUSERBASE", "PYTHONINSPECT"):
    os.environ.pop(_python_variable, None)  # дочерние python3 (ufw и др.) не должны подхватить чужие модули

DIRECTORY = Path("/opt/fw")
TRUSTED = DIRECTORY / "trusted.txt"
UPDATER = DIRECTORY / "update-fw.sh"
ASN_FILE = DIRECTORY / "asn.txt"
EXTRA = DIRECTORY / "extra.txt"
PRESETS_FILE = DIRECTORY / "presets.conf"
SOURCES = DIRECTORY / "sources.txt"
ERROR_LOG = DIRECTORY / "errors.log"
SOURCE_NAME = r"[A-Za-z0-9._-]+"
SOURCE_PATH = r"[A-Za-z0-9._~+-]+(?:/[A-Za-z0-9._~+-]+)*"
GIST_OWNER = r"[A-Za-z0-9-]+"
GIST_ID = r"[0-9a-f]{4,40}"
GIST_FILE = r"[A-Za-z0-9._-]+"
PRESETS = {
    "skipa": "RU-сканеры (Skipa)",
    "antiscanner": "Дополнительные сканеры (AntiScanner)",
    "classic": "Классические сканеры",
    "fofa": "FOFA + Quake",
}
LOCAL_CONFIG = DIRECTORY / "local.conf"
MENU_FILE = Path("/usr/local/sbin/fw-menu")
SERVICE_FILE = Path("/etc/systemd/system/fw-update.service")
TIMER_FILE = Path("/etc/systemd/system/fw-update.timer")
EARLY_SERVICE_FILE = Path("/etc/systemd/system/fw-early.service")
WATCHDOG_SERVICE_FILE = Path("/etc/systemd/system/fw-watchdog.service")
WATCHDOG_TIMER_FILE = Path("/etc/systemd/system/fw-watchdog.timer")
NFT_DROPIN = Path("/etc/systemd/system/nftables.service.d/10-fw-restore.conf")
SCHEDULE_FILE = TIMER_FILE.with_name(TIMER_FILE.name + ".d") / "10-fw-menu-schedule.conf"
SETTING_FILES = ("fw.conf", "local.conf", "extra.txt", "trusted.txt", "trusted.local.txt",
                 "asn.txt", "sources.txt", "presets.conf", "wide-ok.txt", "private-ok.txt")
REINSTALL_GUARD = "fw_reinstall_guard"
PROXY_NAMES = {
    "nginx", "nginx-proxy", "nginx-proxy-manager", "openresty", "swag",
    "caddy", "traefik", "haproxy", "envoy", "apache2", "httpd",
}
INBOUND_NAMES = {"xray", "rw-core"}
PANEL_NAMES = {"x-ui", "3x-ui"}
NETWORK_PROCESSES = PROXY_NAMES | INBOUND_NAMES | PANEL_NAMES | {"rw-node"}


def owner_name(raw):
    # 3x-ui запускает ядро как xray-linux-<arch>; в ss имя обрезано до 15 символов.
    return "xray" if raw.startswith("xray-linux") else clean_text(raw)


def process_role(name):
    if name in INBOUND_NAMES:
        return "inbound"
    if name == "rw-node":
        return "node"
    if name in PANEL_NAMES:
        return "panel"
    if name in PROXY_NAMES:
        return "proxy"
    return None


def parse_network(value):
    if "%" in value:
        raise ValueError("укажи адрес без зоны интерфейса")
    network = ipaddress.ip_network(value)
    if network.version == 6 and network.prefixlen >= 96 and network.network_address.ipv4_mapped is not None:
        network = ipaddress.ip_network((network.network_address.ipv4_mapped, network.prefixlen - 96))  # ::ffff:a.b.c.d/N — это IPv4-сеть
    if network.prefixlen == 0:
        raise ValueError("сеть /0 открыла бы доступ всем адресам")
    if network.prefixlen < (4 if network.version == 4 else 7):
        raise ValueError("слишком широкая сеть: она открыла бы доступ почти всем адресам")
    return network


def ssh_client():
    # sudo сбрасывает SSH_CONNECTION, поэтому адрес ищется и другими способами.
    return admin_address()


def entries(path):
    if path.exists():
        for line in path.read_text(encoding="utf-8-sig").splitlines():
            value = "".join(line.partition("#")[0].split())
            if value:
                yield value


def networks_from_file(path):
    for value in entries(path):
        try:
            yield parse_network(value)
        except ValueError:
            continue


def trusted_networks():
    for path in (TRUSTED, DIRECTORY / "trusted.local.txt"):
        yield from networks_from_file(path)


def network_text(network):
    if network.prefixlen == network.max_prefixlen:
        address = network.network_address
        return str(getattr(address, "ipv4_mapped", None) or address)  # ::ffff:a.b.c.d — это обычный IPv4
    return str(network)


def write_text_atomic(path, text):
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", errors="surrogateescape", dir=path.parent, delete=False) as staged:
        staged_path = Path(staged.name)
        try:
            staged.write(text)
            staged.close()
            staged_path.replace(path)
        finally:
            staged_path.unlink(missing_ok=True)


def append_entries(path, values):
    # Замок вокруг «прочитал → дописал → записал»: два одновременных вызова не затирают друг друга.
    lock = os.open(path.parent / ".append.lock", os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX)
        try:
            current = path.read_text(encoding="utf-8", errors="surrogateescape") if path.exists() else ""
        except OSError as error:
            print(f"Не удалось прочитать {path}: {error.strerror or error}", file=sys.stderr)
            raise SystemExit(1)
        if current and not current.endswith("\n"):
            current += "\n"
        write_text_atomic(path, current + "\n".join(values) + "\n")
    finally:
        os.close(lock)


HOSTNAME_RE = re.compile(r"^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")


def parse_trusted(value):
    # Адрес или подсеть возвращаются как сеть, иначе допускается только имя хоста (DDNS), например home.example.com.
    try:
        ipaddress.ip_network(value)
    except ValueError:
        name = value.lower()
        if HOSTNAME_RE.match(name):
            return name
        raise ValueError(f"«{value}» — не IP-адрес, не подсеть и не DDNS-адрес вида home.example.com")
    return parse_network(value)


def trusted_names():
    names = []
    for path in (TRUSTED, DIRECTORY / "trusted.local.txt"):
        for value in entries(path):
            name = value.lower()
            try:
                ipaddress.ip_network(value)
            except ValueError:
                if HOSTNAME_RE.match(name) and name not in names:
                    names.append(name)
    return names


def add_trusted():
    value = input("IPv4, IPv6, CIDR или DDNS-адрес через пробел (или ssh для текущего подключения): ").strip()
    if not value:
        return
    if value.lower() == "ssh":
        value = ssh_client()
        if not value:
            print("Адрес SSH-подключения недоступен. Введи его вручную.")
            return
    items = dict.fromkeys(parse_trusted(item) for item in value.split())

    with (DIRECTORY / ".trusted.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        existing = set(trusted_networks()) | set(trusted_names())
        addresses = [item if isinstance(item, str) else network_text(item) for item in items if item not in existing]
        if not addresses:
            print("Все указанные записи уже есть.")
            return
        append_entries(TRUSTED, addresses)
    print(f"Добавлено: {', '.join(addresses)}.")
    if any(isinstance(item, str) for item in items):
        print("DDNS-адрес превращается в IP при каждом плановом обновлении. Чтобы смену IP подхватывало быстрее,")
        print("задай частоту: «Проверить и применить правила» → «Настроить расписание обновления» → 3 (раз в 3 часа).")
    offer_apply()


TRUSTED_OLD_DAYS = 14


def trusted_records():
    # Записи обоих файлов доверенных: файл, адрес, комментарий, признак «добавлен установщиком» и дата.
    records = []
    for path in (TRUSTED, DIRECTORY / "trusted.local.txt"):
        if not path.exists():
            continue
        for line in path.read_text(encoding="utf-8-sig").splitlines():
            body, _, comment = line.partition("#")
            value = "".join(body.split())
            if not value:
                continue
            comment = comment.strip()
            found = re.search(r"\d{4}-\d{2}-\d{2}", comment)
            added = None
            if found:
                try:
                    added = datetime.date.fromisoformat(found[0])
                except ValueError:
                    added = None
            records.append({"path": path, "value": value, "auto": comment.startswith("авто"), "added": added})
    return records


def trusted_age(record):
    return (datetime.date.today() - record["added"]).days if record["added"] else None


def trusted_note(record):
    age = trusted_age(record)
    if record["auto"]:
        return f"  — добавлен установщиком {record['added']}, {age} дн. назад" if record["added"] else "  — добавлен установщиком"
    if record["added"]:
        return f"  — добавлен {record['added']}"
    return ""


def warn_old_trusted():
    for record in trusted_records():
        age = trusted_age(record)
        if record["auto"] and age is not None and age > TRUSTED_OLD_DAYS:
            paint(33, f"  Внимание: адрес {record['value']} добавлен установщиком {age} дн. назад. "
                      "Если он больше не нужен, удали его: «Настроить доступ» → «Удалить доверенные адреса».")


def show_trusted():
    records = trusted_records()
    for path in (TRUSTED, DIRECTORY / "trusted.local.txt"):
        if path.exists():
            print(f"{path}:")
            items = [record for record in records if record["path"] == path]
            if not items:
                print("(пусто)")
            for record in items:
                print(f"  {record['value']}{trusted_note(record)}")


def remove_trusted():
    records = trusted_records()
    if not records:
        print("Доверенных адресов нет.")
        return
    client = ssh_client()
    for number, record in enumerate(records, 1):
        mark = "  ← адрес этого подключения" if client and record["value"] == client else ""
        print(f"  {number}. {record['value']}{trusted_note(record)}{mark}")
    answer = input("Номера или адреса через пробел для удаления (Enter — отмена): ").strip()
    if not answer:
        return
    chosen = set()
    for token in answer.replace(",", " ").split():
        if token.isdigit() and 1 <= int(token) <= len(records):
            chosen.add(records[int(token) - 1]["value"])
        elif any(record["value"] == token for record in records):
            chosen.add(token)
        else:
            print(f"«{token}» в списке нет. Ничего не удалено.")
            return
    if input(f"Удалить из доверенных: {', '.join(sorted(chosen))}? Введи «да»: ").strip().casefold() != "да":
        print("Отменено.")
        return
    removed = []
    with (DIRECTORY / ".trusted.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        # Файлы перечитываются под блокировкой: удаляются строки с выбранными адресами, остальное не меняется.
        for path in (TRUSTED, DIRECTORY / "trusted.local.txt"):
            if not path.exists():
                continue
            kept = []
            for line in path.read_text(encoding="utf-8-sig").splitlines():
                value = "".join(line.partition("#")[0].split())
                if value in chosen:
                    removed.append(value)
                else:
                    kept.append(line)
            write_text_atomic(path, "".join(item + "\n" for item in kept))
    print(f"Удалено: {', '.join(dict.fromkeys(removed))}.")
    if client and client in chosen:
        print("Это адрес вашего текущего подключения: если он не российский, после применения правил 443 для него закроется. SSH это не затрагивает.")
    offer_apply()


def parse_asn(value):
    number = r"(?:AS)?([0-9]{1,10})"
    match = re.fullmatch(number, value, re.IGNORECASE)
    if not match:
        site = (
            r"(?:https?://)?(?:www\.)?"
            r"(?:bgp\.tools/as/|stat\.ripe\.net/(?:resource/)?|bgp\.he\.net/|ipinfo\.io/)"
        )
        match = re.fullmatch(site + number + r"/?(?:[?#]\S*)?", value, re.IGNORECASE)
    if not match or not 1 <= int(match[1]) <= 4294967295:
        raise ValueError("введи номер или прямую ссылку на ASN в bgp.tools, RIPEstat, Hurricane Electric или IPinfo")
    return f"AS{int(match[1])}"


def announced_prefixes(asn):
    url = f"https://stat.ripe.net/data/announced-prefixes/data.json?resource={asn}"
    result = subprocess.run(["curl", "-fsS", "--max-time", "30", "--max-filesize", str(MAX_REPLY_BYTES), url],
                            text=True, capture_output=True, check=False)
    if result.returncode:
        raise ValueError(f"RIPEstat не ответил для {asn}: {result.stderr.strip() or 'запрос не прошёл'}")
    if len(result.stdout) > MAX_REPLY_BYTES:
        raise ValueError(f"ответ RIPEstat для {asn} больше предела {MAX_REPLY_BYTES} байт")
    try:
        payload = json.loads(result.stdout)
        resource = str(payload["data"]["resource"]).upper().removeprefix("AS")
        if payload["status"] != "ok" or resource != asn[2:]:
            raise ValueError("неожиданный результат")
        networks = {parse_network(item["prefix"]) for item in payload["data"]["prefixes"]}
    except (AttributeError, KeyError, TypeError, ValueError, RecursionError) as error:
        raise ValueError(f"RIPEstat вернул некорректный ответ для {asn}") from error
    return sorted(networks, key=lambda network: (network.version, network))


def lookup_asn():
    value = input("Номер ASN или прямая ссылка на его страницу: ").strip()
    if not value:
        return
    asn = parse_asn(value)
    networks = announced_prefixes(asn)
    if not networks:
        print(f"RIPEstat не вернул подсети для {asn}.")
        return
    for version in (4, 6):
        prefixes = [str(network) for network in networks if network.version == version]
        print(f"{asn} IPv{version}: {len(prefixes)}")
        for prefix in prefixes:
            print(f"  {prefix}")

    if asn in {entry.upper() for entry in entries(ASN_FILE)}:
        print(f"{asn} уже есть в {ASN_FILE}.")
        return
    if input(f"Добавить {asn} в список блокировки? Введи «да»: ").strip().casefold() != "да":
        return
    with (DIRECTORY / ".asn.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if asn in {entry.upper() for entry in entries(ASN_FILE)}:
            print(f"{asn} уже есть в {ASN_FILE}.")
            return
        append_entries(ASN_FILE, [asn])
    print(f"{asn} сохранён.")
    offer_apply()


def extra_covers(network):
    for existing in networks_from_file(EXTRA):
        if existing.version == network.version and network.subnet_of(existing):
            print(f"Запись {network_text(existing)} в extra.txt уже покрывает {network_text(network)}.")
            return True
    return False


def add_blocked_address():
    value = input("IPv4, IPv6 или подсеть для блокировки: ").strip()
    if not value:
        return
    network = parse_network(value)
    address = network_text(network)
    if extra_covers(network):
        return
    if input(f"Добавить в extra.txt запись {address}? Введи «да»: ").strip().casefold() != "да":
        return
    with (DIRECTORY / ".extra.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if extra_covers(network):
            return
        append_entries(EXTRA, [address])
    print(f"Добавлено в extra.txt: {address}.")
    offer_apply()


def parse_source(value):
    """Ссылка на файл в репозитории GitHub → запись «владелец/репозиторий@ветка/путь»."""
    value = re.sub(r"[?#].*$", "", value.strip())
    repo = rf"({SOURCE_NAME}/{SOURCE_NAME})"
    branch = rf"(?:refs/heads/)?({SOURCE_NAME})"
    path = rf"({SOURCE_PATH})"
    patterns = (
        rf"{repo}@({SOURCE_NAME})/{path}",
        rf"https://raw\.githubusercontent\.com/{repo}/{branch}/{path}",
        rf"https://(?:www\.)?github\.com/{repo}/(?:blob|raw)/{branch}/{path}",
        rf"https://(?:cdn|fastly)\.jsdelivr\.net/gh/{repo}@({SOURCE_NAME})/{path}",
    )
    gist = (rf"gist:({GIST_OWNER})/({GIST_ID})/({GIST_FILE})",
            rf"https://gist\.githubusercontent\.com/({GIST_OWNER})/({GIST_ID})/raw/(?:[0-9a-f]{{40}}/)?({GIST_FILE})")
    for pattern in gist:
        match = re.fullmatch(pattern, value)
        if match:
            if match[3] in (".", "..") or re.fullmatch(r"[0-9a-f]{40}", match[3]):
                raise ValueError("в ссылке нет имени файла: открой gist и нажми Raw у нужного файла")
            spec = f"gist:{match[1]}/{match[2]}/{match[3]}"
            if ".." not in spec:
                return spec
    for pattern in patterns:
        match = re.fullmatch(pattern, value)
        if match:
            spec = f"{match[1]}@{match[2]}/{match[3]}"
            if ".." not in spec:
                return spec
    raise ValueError("нужна ссылка на файл в репозитории GitHub (страница файла или кнопка Raw) "
                     "или на файл gist: ссылка Raw вида gist.githubusercontent.com/владелец/id/raw/файл. "
                     "Ветки с «/» в имени и файлы из релизов не поддерживаются")


def fetch_source(spec):
    repo, _, rest = spec.partition("@")
    urls = (f"https://raw.githubusercontent.com/{repo}/{rest}",
            f"https://cdn.jsdelivr.net/gh/{spec}",
            f"https://fastly.jsdelivr.net/gh/{spec}")
    if spec.startswith("gist:"):
        owner_id, _, name = spec[5:].rpartition("/")
        urls = (f"https://gist.githubusercontent.com/{owner_id}/raw/{name}",)
    for url in urls:
        result = subprocess.run(
            ["curl", "-fsSL", "--proto", "=https", "--proto-redir", "=https",
             "--connect-timeout", "4", "--max-time", "15", "--max-filesize", "20000000", url],
            capture_output=True, check=False)
        if result.returncode == 0:
            return result.stdout.decode("utf-8-sig")
    if spec.startswith("gist:"):
        raise ValueError("файл не скачался с gist.githubusercontent.com: проверь владельца, id и имя файла (с учётом регистра)")
    raise ValueError("список не скачался ни с GitHub, ни с зеркал jsDelivr. Проверь ссылку и ветку")


def prefix_limits():
    script = (
        'source "$1/fw.conf"; [ -f "$1/local.conf" ] && source "$1/local.conf"; '
        'printf "%s %s\\n" "${MIN_PREFIX4:-8}" "${MIN_PREFIX6:-16}"'
    )
    values = probe_output("bash", "-c", script, "fw-menu", str(DIRECTORY)).split()
    if len(values) == 2 and all(value.isdigit() for value in values):
        return {4: int(values[0]), 6: int(values[1])}
    return {4: 8, 6: 16}


def source_networks(text, limits):
    """Проверяет список так же, как скрипт обновления: строка — IP или подсеть."""
    networks = []
    for number, raw in enumerate(text.splitlines(), 1):
        value = raw.partition("#")[0].strip()
        if not value:
            continue
        try:
            network = ipaddress.ip_network(value)
        except ValueError:
            raise ValueError(f"строка {number} не IP и не подсеть: {clean_text(value)[:60]}") from None
        if network.prefixlen < limits[network.version]:
            raise ValueError(f"слишком широкая сеть {network} (порог /{limits[network.version]})")
        networks.append(network)
    if not networks:
        raise ValueError("в списке нет ни одного адреса")
    return networks


def add_source():
    current = list(entries(SOURCES))
    if current:
        print("Свои списки:")
        for value in current:
            print(f"  {value}")
    value = input("Ссылка на файл списка в репозитории GitHub или на Raw-файл gist (Enter — отмена): ").strip()
    if not value:
        return
    spec = parse_source(value)
    if spec in current:
        print(f"Список {spec} уже добавлен.")
        return
    networks = source_networks(fetch_source(spec), prefix_limits())
    print(f"Список {spec}")
    for version in (4, 6):
        merged = list(ipaddress.collapse_addresses(n for n in networks if n.version == version))
        note = f", адресов {sum(n.num_addresses for n in merged)}" if version == 4 and merged else ""
        print(f"  IPv{version}: записей {len(merged)}{note}")
    client = ssh_client()
    if client:
        address = ipaddress.ip_address(client)
        if any(address in network for network in networks) and not any(
                address in network for network in trusted_networks()):
            print("Адрес этого SSH-подключения есть в списке и не внесён в доверенные: после применения "
                  "правил связь оборвётся. Сначала добавь его в «Настроить доступ».")
            return
    print("Адреса из списка блокируются на всех портах. Доверенные адреса и API_ALLOW проходят раньше.")
    if input("Добавить список в блокировку? Введи «да»: ").strip().casefold() != "да":
        return
    with (DIRECTORY / ".sources.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if spec in set(entries(SOURCES)):
            print(f"Список {spec} уже добавлен.")
            return
        append_entries(SOURCES, [spec])
    print("Список сохранён и будет обновляться вместе со штатными.")
    offer_apply()


def manage_presets():
    while True:
        enabled = set(entries(PRESETS_FILE)) if PRESETS_FILE.exists() else set(PRESETS)
        unknown = enabled - PRESETS.keys()
        if unknown:
            raise ValueError(f"неизвестные пресеты в {PRESETS_FILE}: {', '.join(sorted(unknown))}")
        names = list(PRESETS)
        print("\nПресеты блокировки")
        for number, name in enumerate(names, 1):
            print(f"{number}. {PRESETS[name]} — {'включён' if name in enabled else 'выключен'}")
        print("0. Назад")
        choice = input("Выбери пресет для переключения: ").strip()
        if choice == "0":
            return
        if choice not in {str(number) for number in range(1, len(names) + 1)}:
            continue
        name = names[int(choice) - 1]
        action = "Выключить" if name in enabled else "Включить"
        if input(f"{action} {PRESETS[name]}? Введи «да»: ").strip().casefold() != "да":
            continue
        with (DIRECTORY / ".presets.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            latest = set(entries(PRESETS_FILE)) if PRESETS_FILE.exists() else set(PRESETS)
            if name in enabled:
                latest.discard(name)
            else:
                latest.add(name)
            write_text_atomic(PRESETS_FILE, "".join(key + "\n" for key in PRESETS if key in latest))
        print("Выбор сохранён. Чтобы обновить правила, открой «Проверить и применить правила».")


def remove_manual_entries():
    print("1. Удалить ручные IP или подсети\n2. Удалить ASN\n3. Удалить свой список с GitHub\n0. Назад")
    choice = input("Выбор: ").strip()
    kinds = {
        "1": (EXTRA, parse_network, ".extra.lock"),
        "2": (ASN_FILE, parse_asn, ".asn.lock"),
        "3": (SOURCES, parse_source, ".sources.lock"),
    }
    if choice not in kinds:
        return
    path, normalize, lock_name = kinds[choice]
    values = list(entries(path))
    if not values:
        print("Список пуст.")
        return
    for number, value in enumerate(values, 1):
        print(f"{number}. {value}")
    selected = input("Номера записей через пробел (Enter — отмена): ").split()
    if not selected:
        return
    if any(not item.isascii() or not item.isdigit() or not 1 <= int(item) <= len(values) for item in selected):
        raise ValueError("укажи номера из списка")
    def normal(value):
        try:
            return normalize(value)
        except ValueError:
            return "".join(value.split())  # запись, которую нормализатор уже не принимает (слишком широкая сеть)

    targets = {normal(values[int(item) - 1]) for item in selected}
    if input("Удалить выбранные записи? Введи «да»: ").strip().casefold() != "да":
        return
    lock_path = DIRECTORY / lock_name
    with lock_path.open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        kept = []
        for line in path.read_text(encoding="utf-8-sig").splitlines(keepends=True):
            value = "".join(line.partition("#")[0].split())
            if not value or normal(value) not in targets:
                kept.append(line)
        write_text_atomic(path, "".join(kept))
    print("Записи удалены. Адрес может оставаться заблокированным через другие ASN, подсети, списки или пресеты.")
    offer_apply()


def run(*command):
    return subprocess.run(command, check=False).returncode == 0


def probe_output(*command, timeout=4, on_timeout=""):
    try:
        result = subprocess.run(command, text=True, errors="replace", capture_output=True, timeout=timeout, check=False)
    except subprocess.TimeoutExpired:
        return on_timeout
    except OSError:
        return ""
    return result.stdout if result.returncode == 0 else ""


def socket_listeners(output, unix=False):
    listeners = set()
    for line in output.splitlines():
        prefix, _, _ = line.partition("users:")
        owners = [owner_name(raw) for raw in re.findall(r'\("([^"]+)",pid=', line)]
        fields = prefix.split()
        if unix:
            endpoints = re.findall(r"(?<!\S)(?:/|@)\S+", prefix)
        else:
            endpoints = fields[-2:-1] if len(fields) >= 5 else []
        for owner in owners:
            listeners.update((owner, endpoint) for endpoint in endpoints)
    return listeners


def report_socket_roles(tcp, unix):
    for name, endpoint in sorted(tcp):
        if name in INBOUND_NAMES:
            print(f"Inbound — TCP {endpoint} ({name})")
        elif name == "rw-node":
            print(f"Управление нодой — TCP {endpoint} ({name})")
        elif name in PANEL_NAMES:
            print(f"Панель x-ui — TCP {endpoint} ({name})")
        elif name in PROXY_NAMES:
            print(f"{name} — TCP {endpoint}")
    for name, endpoint in sorted(unix):
        if name in PROXY_NAMES:
            print(f"{name} — Unix-сокет {clean_text(endpoint)}")
    tcp_proxies = {name for name, _ in tcp if name in PROXY_NAMES}
    if tcp_proxies:
        print(f"Внимание: возможный reverse proxy на сервере ({', '.join(sorted(tcp_proxies))}).")
        print("Если панель и Inbound на общем внешнем порту, геофильтр затронет оба.", flush=True)
        print("Связь reverse proxy с Inbound по конфигурации не подтверждена.")


def local_docker_command():
    endpoint = os.environ.get("DOCKER_HOST", "")
    if not endpoint.startswith("unix://"):
        endpoint = "unix:///var/run/docker.sock"
    return ["docker", "--host", endpoint]


def docker_network_inventory(command):
    identifiers = [value for value in probe_output(*command, "ps", "-q").splitlines()
                   if re.fullmatch(r"[0-9a-f]{4,64}", value)]
    if not identifiers:
        return []
    template = (
        '{"name":{{json .Name}},"image":{{json .Config.Image}},"pid":{{.State.Pid}},'
        '"network":{{json .HostConfig.NetworkMode}},"ports":{{json .NetworkSettings.Ports}}}'
    )
    output = probe_output(*command, "inspect", "--format", template, *identifiers)
    containers = []
    for line in output.splitlines():
        try:
            container = json.loads(line)
            if isinstance(container, dict) and isinstance(container.get("pid"), int) and container["pid"] > 0:
                containers.append(container)
        except (ValueError, RecursionError):
            continue
    return containers


def warn_reverse_proxy():
    tcp = socket_listeners(probe_output("ss", "-H", "-lntp"))
    unix = socket_listeners(probe_output("ss", "-H", "-lxnp"), unix=True)
    known_host = any(name in NETWORK_PROCESSES for name, _ in tcp | unix)
    command = local_docker_command()
    containers = docker_network_inventory(command)
    if known_host:
        print("Проверка reverse proxy и Inbound на хосте")
        report_socket_roles(tcp, unix)
    observed = {name for name, _ in tcp | unix}
    checked_namespaces = set()
    for container in containers:
        if container.get("network") == "host":
            continue
        pid = container["pid"]
        try:
            namespace = os.stat(f"/proc/{pid}/ns/net").st_ino
        except OSError:
            namespace = pid
        if namespace in checked_namespaces:
            continue
        checked_namespaces.add(namespace)
        prefix = ["nsenter", "-t", str(pid), "-n", "--", "ss", "-H"]
        inner_tcp = socket_listeners(probe_output(*prefix, "-lntp"))
        inner_unix = socket_listeners(probe_output(*prefix, "-lxnp"), unix=True)
        detected = {name for name, _ in inner_tcp | inner_unix} & NETWORK_PROCESSES
        if not detected:
            continue
        observed.update(detected)
        name = str(container.get("name", "")).lstrip("/") or str(pid)
        print(f"Контейнер {name} — режим сети {container.get('network', 'не определён')}")
        report_socket_roles(inner_tcp, inner_unix)
        for target, bindings in (container.get("ports") or {}).items():
            for binding in bindings or []:
                print(f"  Опубликован порт {binding['HostIp']}:{binding['HostPort']} → {target}")
        print("  Указанные слушающие сокеты находятся внутри контейнера.")
    images = [container.get("image", "") for container in containers]
    if not containers:
        images = probe_output(*command, "ps", "--format", "{{.Image}}").splitlines()
    image_names = {image.rsplit("/", 1)[-1].split("@", 1)[0].split(":", 1)[0] for image in images}
    for name in sorted((image_names & PROXY_NAMES) - observed):
        print(f"Контейнер {name} обнаружен. Его слушающий сокет пока не определён.")


def parse_listeners(output):
    """Строки `ss -H -lntup` → множество (протокол, порт, процесс, только_loopback)."""
    found = set()
    for line in output.splitlines():
        prefix, _, users = line.partition("users:")
        fields = prefix.split()
        if len(fields) < 5 or fields[0] not in {"tcp", "udp"}:
            continue
        host, _, port = fields[4].rpartition(":")
        if not port.isdigit():
            continue
        address = host.strip("[]").partition("%")[0]
        loopback = "%lo" in host or address.startswith("127.") or address == "::1"
        names = [owner_name(raw) for raw in re.findall(r'\("([^"]+)",pid=', users)] or [""]
        found.update((fields[0], int(port), name, loopback) for name in names)
    return found


def ufw_policy(output):
    """Разбор `ufw status verbose`. None — ufw выключен или его нет."""
    if not re.search(r"^Status: active", output, re.MULTILINE):
        return None
    default = re.search(r"^Default: (\w+) \(incoming\)", output, re.MULTILINE)
    rules = []
    pattern = re.compile(
        r"^(\d+(?::\d+)?(?:,\d+(?::\d+)?)*)(?:/(tcp|udp))?(?: \(v6\))?\s+"
        r"(?:ALLOW|LIMIT)(?: IN)?\s+(.+?)\s*(?:#.*)?$"
    )
    for line in output.splitlines():
        match = pattern.match(line.strip())
        if not match:
            continue
        ranges = []
        for part in match[1].split(","):
            low, _, high = part.partition(":")
            ranges.append((int(low), int(high or low)))
        source = match[3].strip()
        rules.append((ranges, match[2], None if source.startswith("Anywhere") else source))
    return {"allow": bool(default) and default[1] == "allow", "rules": rules}


def exposure(policy, protocol, port):
    """Доступность порта снаружи по ufw: (open|limited|closed, источники)."""
    if policy is None or policy["allow"]:
        return "open", []
    sources = []
    for ranges, rule_protocol, source in policy["rules"]:
        if rule_protocol not in (None, protocol):
            continue
        if not any(low <= port <= high for low, high in ranges):
            continue
        if source is None:
            return "open", []
        sources.append(source)
    return ("limited", sorted(set(sources))) if sources else ("closed", [])


def classify(listeners, policy, containers, inner, x_ui_installed):
    """Профиль сервера и точки входа по собранным фактам. Ничего не запускает."""
    entries = []
    for protocol, port, name, loopback in sorted(listeners):
        role = process_role(name)
        if role and not loopback:
            state, sources = exposure(policy, protocol, port)
            entries.append({"protocol": protocol, "port": port, "name": name, "role": role,
                            "state": state, "sources": sources, "container": None})
    for container in containers:
        if container.get("network") == "host":
            continue
        title = str(container.get("name", "")).lstrip("/")
        inside = inner.get(title, set())
        for target, bindings in (container.get("ports") or {}).items():
            inner_port, _, protocol = target.partition("/")
            owners = sorted({name for proto, port, name, _ in inside
                             if proto == protocol and str(port) == inner_port and process_role(name)})
            for binding in bindings or []:
                host_ip = binding.get("HostIp", "")
                if host_ip.startswith("127.") or host_ip == "::1" or not str(binding.get("HostPort", "")).isdigit():
                    continue
                for name in owners:
                    entries.append({"protocol": protocol, "port": int(binding["HostPort"]), "name": name,
                                    "role": process_role(name), "state": "published",
                                    "sources": [], "container": title})
    unique = {(e["protocol"], e["port"], e["name"], e["state"]): e for e in entries}
    entries = sorted(unique.values(), key=lambda e: (e["role"], e["port"], e["protocol"]))

    images = [str(container.get("image", "")) for container in containers]
    names = {name for _, _, name, _ in listeners}
    has_node = "rw-node" in names or any(image.startswith("remnawave/node") for image in images)
    has_panel = any(image.startswith("remnawave/backend") for image in images)
    has_xui = x_ui_installed or bool(names & PANEL_NAMES)
    reachable = [e for e in entries if e["state"] != "closed"]
    published = [e for e in reachable if e["state"] == "published" and e["role"] == "inbound"]
    direct_tcp = [e for e in reachable if e["role"] == "inbound" and e["protocol"] == "tcp"]
    proxies = [e for e in reachable if e["role"] == "proxy" and e["state"] != "published"]
    behind_proxy = bool(proxies) and not direct_tcp and not has_node

    if has_node and has_panel:
        profile = "панель и нода RemnaWave на одном сервере"
    elif has_node:
        profile = "нода RemnaWave"
    elif published:
        profile = "Inbound в Docker-контейнере с опубликованными портами"
    elif has_xui and behind_proxy:
        profile = "3x-ui за reverse proxy"
    elif has_xui:
        profile = "3x-ui, Inbound слушает напрямую"
    elif behind_proxy and "xray" in names:
        profile = "Xray за reverse proxy"
    else:
        profile = "не определён"

    suggested = {e["port"] for e in reachable if e["role"] == "inbound"}
    if behind_proxy:
        suggested |= {e["port"] for e in proxies if e["port"] != 80}
    return {"profile": profile, "entries": entries, "suggested": suggested,
            "published": sorted({e["port"] for e in published}),
            "listening": {port for _, port, _, loopback in listeners if not loopback}}


def profile_findings(result, geo_ports, api_ports, hook="input"):
    """Расхождения между тем, что слушает сервер, и настройками файрвола."""
    findings = []
    for port in sorted(result["suggested"] - geo_ports):
        owners = sorted({e["name"] for e in result["entries"] if e["port"] == port})
        findings.append(f"Порт {port} ({', '.join(owners)}) принимает подключения снаружи, но в геофильтре его нет.")
    idle = sorted(geo_ports - result["listening"] - set(result["published"]))
    index = 0
    while index < len(idle):
        end = index
        while end + 1 < len(idle) and idle[end + 1] == idle[end] + 1:
            end += 1
        if end == index:
            findings.append(f"Порт {idle[index]} есть в геофильтре, но его никто не слушает.")
        else:
            findings.append(f"Порты {idle[index]}–{idle[end]} ({end - index + 1} шт.) есть в геофильтре, но их никто не слушает.")
        index = end + 1
    if 80 in geo_ports:
        findings.append("Порт 80 в геофильтре: проверка Let's Encrypt приходит из-за границы, продление сертификата сломается.")
    if result["published"] and hook != "prerouting":
        ports = ", ".join(map(str, result["published"]))
        findings.append(f"Порты {ports} опубликованы из контейнера: правила на хуке input на них не действуют. "
                        "Открой «Проверить и применить правила»: меню предложит переключить хук на prerouting само.")
    for entry in result["entries"]:
        if entry["role"] == "node" and entry["state"] == "open" and entry["port"] not in api_ports:
            findings.append(f"Порт управления нодой {entry['port']} открыт для всех. "
                            "Закрой его на IP панели в «Настроить доступ».")
        if entry["role"] == "panel" and entry["state"] != "closed" and entry["port"] in geo_ports:
            findings.append(f"Веб-порт панели {entry['port']} попадает под геофильтр: из-за границы панель не откроется.")
    if result["profile"] == "панель и нода RemnaWave на одном сервере":
        findings.append("Панель и нода делят сервер: геофильтр на общем порту закроет панель из-за границы.")
    return findings


HOOK_BEGIN, HOOK_END = "# BEGIN FW-MENU HOOK", "# END FW-MENU HOOK"


def save_hook(hook):
    """HOOK в управляемом блоке local.conf: он читается после fw.conf и перекрывает его."""
    managed_block = re.compile(r"(?ms)^" + re.escape(HOOK_BEGIN) + r"\n(?:(?!" + re.escape(HOOK_BEGIN) + r").)*?^" + re.escape(HOOK_END) + r"(?:\n|$)")
    with (DIRECTORY / ".api.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        current = LOCAL_CONFIG.read_text(encoding="utf-8") if LOCAL_CONFIG.exists() else ""
        current, count = managed_block.subn("", current)
        if count > 1 or HOOK_BEGIN in current or HOOK_END in current:
            raise ValueError("проверь границы блока FW-MENU HOOK в local.conf")
        prefix = current.rstrip("\n") + "\n\n" if current.rstrip("\n") else ""
        write_text_atomic(LOCAL_CONFIG, f"{prefix}{HOOK_BEGIN}\nHOOK={hook}\n{HOOK_END}\n")


def ask_prerouting_hook():
    """Есть порты из Docker-контейнера, а хук input: они идут мимо него. True — пользователь согласился на prerouting."""
    try:
        result = collect_profile()
        _, _, hook = configured_ports()
    except (OSError, ValueError, KeyError, subprocess.SubprocessError):
        return False
    if not result["published"] or hook == "prerouting":
        return False
    ports = ", ".join(map(str, result["published"]))
    print()
    paint(33, f"Порты {ports} опубликованы из Docker-контейнера: правила на хуке input на них не действуют.")
    print("Нужен хук prerouting: он ловит и трафик контейнеров. Строка HOOK=prerouting запишется в /opt/fw/local.conf.")
    print("Если подтверждение применения не придёт, настройка вернётся вместе с прежними правилами.")
    return input("Переключить фильтр на prerouting? Введи «да», Enter — оставить input: ").strip().casefold() == "да"


def quiet(*command):
    """Команда выполнилась успешно; её вывод не показывается."""
    try:
        return subprocess.run(command, capture_output=True, timeout=8, check=False).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def port_token_number(token):
    try:
        if token.lower().startswith("0x"):
            number = int(token, 16)
        elif token.isdigit():
            number = int(token, 8) if len(token) > 1 and token[0] == "0" else int(token)
        else:
            import socket
            try:
                number = socket.getservbyname(token, "tcp")
            except OSError:
                number = socket.getservbyname(token)
    except (ValueError, OSError, OverflowError):
        return None
    return number if 1 <= number <= 65535 else None


def port_set(text):
    result = set()
    for token in text.replace(",", " ").split():
        number = port_token_number(token)
        if number is not None:
            result.add(number)
            continue
        low, separator, high = token.partition("-")
        first, last = port_token_number(low), port_token_number(high)
        if separator and first is not None and last is not None and first <= last:
            result.update(range(first, last + 1))
    return result


def configured_ports():
    script = (
        'source "$1/fw.conf"; [ -f "$1/local.conf" ] && source "$1/local.conf"; '
        'geo=${GEO_PORTS:-}; api=${API_PORTS:-}; printf "%s\\n%s\\n%s\\n" "${geo//[$\'\\t\\r\\n\']/ }" "${api//[$\'\\t\\r\\n\']/ }" "${HOOK:-input}"'
    )
    lines = probe_output("bash", "-c", script, "fw-menu", str(DIRECTORY)).splitlines()
    lines += ["", "", "input"]
    geo_ports, api_ports = (port_set(line) for line in lines[:2])
    return geo_ports, api_ports, lines[2].strip() or "input"


def collect_profile():
    try:
        ufw = subprocess.run(["ufw", "status", "verbose"], text=True, capture_output=True, timeout=8,
                             check=False, env={**os.environ, "LC_ALL": "C"}).stdout
    except (OSError, subprocess.TimeoutExpired):
        ufw = ""
    containers = docker_network_inventory(local_docker_command())
    inner = {}
    for container in containers:
        if container.get("network") != "host":
            title = str(container.get("name", "")).lstrip("/")
            inner[title] = parse_listeners(
                probe_output("nsenter", "-t", str(container["pid"]), "-n", "--", "ss", "-H", "-lntup"))
    installed = Path("/etc/systemd/system/x-ui.service").exists() or Path("/usr/local/x-ui").is_dir()
    policy = ufw_policy(ufw)
    result = classify(parse_listeners(probe_output("ss", "-H", "-lntup")), policy, containers, inner, installed)
    result["ufw"] = policy is not None
    return result


def show_profile():
    result = collect_profile()
    geo_ports, api_ports, hook = configured_ports()
    print(f"\nПрофиль сервера — {result['profile']}")
    if hook == "prerouting":
        print("Хук фильтра — prerouting (действует и на порты из контейнеров)")
    print(f"ufw — {'активен' if result['ufw'] else 'не активен или не установлен'}")
    roles = {"inbound": "Inbound", "node": "управление нодой", "panel": "панель", "proxy": "reverse proxy"}
    for entry in result["entries"]:
        state = {"open": "открыт", "closed": "слушает, снаружи закрыт ufw",
                 "limited": "ufw пускает только " + ", ".join(entry["sources"]),
                 "published": f"опубликован из контейнера {entry['container']}"}[entry["state"]]
        notes = []
        if entry["port"] in geo_ports:
            notes.append("в геофильтре")
        if entry["protocol"] == "tcp" and entry["port"] in api_ports:
            notes.append("доступ по списку API_ALLOW")
        tail = f" — {', '.join(notes)}" if notes else ""
        print(f"  {entry['protocol'].upper()} {entry['port']} — {roles[entry['role']]} ({entry['name']}), {state}{tail}")
    if not result["entries"]:
        print("  Известных сервисов на внешних портах нет.")
    findings = profile_findings(result, geo_ports, api_ports, hook)
    if quiet("nft", "list", "chain", "inet", "fw", "input") or (DIRECTORY / "fw.nft").exists():  # цепочка читается быстро, вся таблица с тысячами адресов нет
        disabled = [unit for unit in ("fw-update.service", "fw-update.timer")
                    if not quiet("systemctl", "is-enabled", "--quiet", unit)]
        if disabled:
            findings.append("Автозапуск выключен (" + ", ".join(disabled) + "): списки не обновляются, а после "
                            "перезагрузки правила не поднимутся. Включи: «Проверить и применить правила» → "
                            "«Применить правила и включить таймер».")
    print("Расхождения с настройками:" if findings else "Расхождений с настройками нет.")
    for finding in findings:
        print(f"  ! {finding}")
    return findings


def show_suggestion():
    """Для установщика: строки КЛЮЧ=значение без кавычек и пробелов вокруг «=»."""
    result = collect_profile()
    print(f"PROFILE={result['profile']}")
    print("PORTS=" + " ".join(map(str, sorted(result["suggested"]))))
    print("NODE_PORTS=" + " ".join(str(entry["port"]) for entry in result["entries"]
                                   if entry["role"] == "node" and entry["state"] == "open"))
    print("HOOK=" + ("prerouting" if result["published"] else "input"))


def port_values(value):
    if isinstance(value, int):
        return [str(value)]
    if isinstance(value, dict) and "set" in value:
        return [port for item in value["set"] for port in port_values(item)]
    if isinstance(value, dict) and "range" in value:
        return [f"{value['range'][0]}-{value['range'][1]}"]
    raise ValueError("неожиданный формат порта")


def rule_ports(expressions):
    ports = []
    for expression in expressions:
        match = expression.get("match") or {}
        payload = (match.get("left") or {}).get("payload") or {}
        if payload.get("field") == "dport":
            ports.extend(port_values(match["right"]))
    return ports


def rule_protocols(expressions):
    names = set()
    for expression in expressions:
        match = expression.get("match") or {}
        left = match.get("left") or {}
        if (left.get("meta") or {}).get("key") == "l4proto":
            right = match["right"]
            names.update(right["set"] if isinstance(right, dict) else [right])
        payload = left.get("payload") or {}
        if payload.get("field") == "dport" and payload.get("protocol") in {"tcp", "udp"}:
            names.add(payload["protocol"])
    return sorted(names)


def rule_kind(rule):
    comments = {"api-lock": "api_lock", "api-allow": "api_allow", "LAN_ALLOW": "lan", "scanners": "scanners",
                "non-RU": "non_ru", "ssh-rate": "ssh_rate", "blocklist-ssh": "blocklist"}
    if rule.get("comment") in comments:
        return comments[rule["comment"]]
    expressions = rule.get("expr", [])
    lefts = [(expression.get("match") or {}).get("left") or {} for expression in expressions]
    if any("fib" in left for left in lefts):
        return "transit"
    if '"@tr4"' in json.dumps(expressions) or '"@tr6"' in json.dumps(expressions):
        return "trusted"
    if any((left.get("meta") or {}).get("key") in {"iif", "iifname"} for left in lefts):
        return "loopback"
    if any("ct" in left for left in lefts):
        return "established"
    return "other"


def rule_rate(expressions):
    """Допустимое число новых подключений в минуту из правила с meter (None, если правило другое)."""
    def find_limit(node):
        if isinstance(node, dict):
            if isinstance(node.get("limit"), dict):
                return node["limit"]
            nodes = node.values()
        elif isinstance(node, list):
            nodes = node
        else:
            return None
        for child in nodes:
            found = find_limit(child)
            if found is not None:
                return found
        return None

    for expression in expressions:
        limit = None
        if isinstance(expression, dict):
            update = expression.get("set")
            if isinstance(expression.get("meter"), dict):
                limit = find_limit(expression["meter"].get("stmt"))
            elif isinstance(update, dict) and update.get("op") == "update":
                limit = find_limit(update)  # новая форма: лимит лежит внутри оператора update
        if limit is None:
            continue
        rate, per = limit.get("rate"), limit.get("per", "minute")
        if not str(rate).isdigit():
            return None
        return int(rate) * 60 if per == "second" else int(rate) if per == "minute" else None
    return None


def rate_phrase(rate):
    return f"не больше {rate} новых подключений в минуту" if rate else "число новых подключений в минуту ограничено"


def rule_counter(rule):
    for expression in rule.get("expr", []):
        if "counter" in expression:
            return expression["counter"]["packets"], expression["counter"]["bytes"]
    return 0, 0


class CountedStep(str):
    # Пункт проверки со счётчиком: текст и группа правил, для которой под пунктом печатается строка «Отброшено …».
    def __new__(cls, text, group):
        item = super().__new__(cls, text)
        item.group = group
        return item


def dropped_line(group):
    text = dropped_text(group)
    return "     " + text[0].upper() + text[1:]


def addresses_word(count):
    tail = count % 100
    if 11 <= tail <= 14 or count % 10 == 0 or count % 10 >= 5:
        return "адресов"
    return "адрес" if count % 10 == 1 else "адреса"


def stats_line(group):
    # Статистика «Кто стучится» живёт 7 дней и не сбрасывается при применении правил, в отличие от счётчика пакетов.
    count = group.get("addresses")
    if count is None:
        return ""
    return f"     В статистике «Кто стучится»: {count} {addresses_word(count)} за 7 дней"


def dropped_text(group):
    text = f"отброшено пакетов: {group['packets']}"
    return text + (f", {format_size(group['size'])}" if group["packets"] else "")


def ports_phrase(ports, single, plural):
    return f"{single if len(ports) == 1 else plural} {', '.join(ports)}"


def protocols_phrase(protocols):
    return " и ".join(name.upper() for name in protocols)


STAT_SETS = {"scanners": ("ss4", "ss6"), "non_ru": ("sn4", "sn6"), "ssh_rate": ("sr4", "sr6"), "blocklist": ("bs4", "bs6")}


def stat_address_counts(items):
    # Сколько разных адресов записано в наборах статистики (пара «адрес + порт» считается один раз на адрес).
    # Группа без наборов статистики в результат не попадает.
    found = {}
    for item in items:
        data = item.get("set")
        if not data:
            continue
        for kind, names in STAT_SETS.items():
            if data.get("name") in names:
                addresses = found.setdefault(kind, set())
                for entry in data.get("elem", []):
                    value = (entry.get("elem", entry) if isinstance(entry, dict) else entry)
                    value = value.get("val", value) if isinstance(value, dict) else value
                    if isinstance(value, dict) and value.get("concat"):
                        value = value["concat"][0]
                    addresses.add(str(value))
    return {kind: len(addresses) for kind, addresses in found.items()}


def explain_rules(items):
    """Правила таблицы inet fw простым языком по JSON из `nft -j`."""
    sets = {item["set"]["name"]: len(item["set"].get("elem", [])) for item in items if "set" in item}
    chain = next(item["chain"] for item in items if "chain" in item and item["chain"]["name"] == "input")
    groups = []
    for item in items:
        rule = item.get("rule")
        if not rule or rule.get("chain") != "input":
            continue
        if any("set" in expression for expression in rule.get("expr", [])) and rule.get("comment") not in ("ssh-rate", "blocklist-ssh"):
            continue  # служебная строка статистики «Кто стучится», не правило отбора (правило SSH-лимита тоже пишет в набор)
        kind = rule_kind(rule)
        packets, size = rule_counter(rule)
        if groups and groups[-1]["kind"] == kind and kind in {"api_lock", "api_allow", "trusted", "lan", "scanners", "non_ru", "ssh_rate", "blocklist", "other"}:
            groups[-1]["packets"] += packets
            groups[-1]["size"] += size
            groups[-1]["count"] += 1
            continue
        groups.append({"kind": kind, "packets": packets, "size": size, "count": 1,
                       "ports": rule_ports(rule.get("expr", [])),
                       "protocols": rule_protocols(rule.get("expr", [])),
                       "rate": rule_rate(rule.get("expr", []))})
    kinds = [group["kind"] for group in groups]
    address_counts = stat_address_counts(items)
    for group in groups:
        group["addresses"] = address_counts.get(group["kind"])

    print("\nСписки адресов (записей после объединения подсетей):")
    rows = [("Доверенные, пропускаются всегда", "tr4", "tr6"),
            ("LAN_ALLOW, пропускаются всегда", "lan4", "lan6"),
            ("Сканеры и сети ведомств, блокируются", "sc4", "sc6"),
            ("Российские адреса, допускаются на защищённые порты", "ru4", "ru6")]
    if "blocklist" in kinds:
        rows.append(("Адреса blocklist.de, блокируются на SSH", "bl4", "bl6"))
    if "api_lock" in kinds:
        rows.append(("Допущенные к порту управления", "ap4", "ap6"))
    for label, v4, v6 in rows:
        print(f"  {label} ".ljust(60, ".") + f" IPv4: {sets.get(v4, 0)}, IPv6: {sets.get(v6, 0)}")

    steps = []
    base_merged = "loopback" in kinds and "established" in kinds
    api_lock = next((group for group in groups if group["kind"] == "api_lock"), None)
    for group in groups:
        kind = group["kind"]
        if kind == "loopback":
            steps.append("Подключения самого сервера и ответы на соединения, которые он открыл, — пропускаются."
                         if base_merged else "Подключения самого сервера — пропускаются.")
        elif kind == "established":
            if not base_merged:
                steps.append("Ответы на соединения, которые открыл сам сервер, — пропускаются.")
        elif kind == "transit":
            steps.append("Трафик, адресованный не этому серверу (транзит), — не проверяется, пропускается.")
        elif kind == "api_lock":
            steps.append(CountedStep(f"{ports_phrase(group['ports'], 'Порт управления', 'Порты управления')} "
                                     f"({protocols_phrase(group['protocols']) or 'TCP'}): адреса не из списка допущенных "
                                     "отбрасываются, допущенные — пропускаются.", group))
        elif kind == "api_allow":
            if api_lock is None:
                steps.append(f"{ports_phrase(group['ports'], 'Порт управления', 'Порты управления')} — пропускается.")
        elif kind == "trusted":
            steps.append("Доверенные адреса — пропускаются на все порты.")
        elif kind == "lan":
            steps.append("Адреса LAN_ALLOW — пропускаются до списков сканеров и геофильтра.")
        elif kind == "scanners":
            steps.append(CountedStep("Сканеры и сети ведомств — отбрасываются на всех портах.", group))
        elif kind == "blocklist":
            updated = blocklist_updated()
            steps.append(CountedStep(f"{ports_phrase(group['ports'], 'SSH, порт', 'SSH, порты')}: адреса из списка blocklist.de "
                                     "(перебирали SSH за последние 48 часов) отбрасываются. "
                                     "Список обновляется каждые 6 часов и при суточном обновлении правил" + (f", обновлён {updated}." if updated else "."), group))
        elif kind == "ssh_rate":
            steps.append(CountedStep(f"{ports_phrase(group['ports'], 'SSH, порт', 'SSH, порты')}: с одного адреса "
                                     f"{rate_phrase(group['rate'])}, лишние отбрасываются. "
                                     "Открытые сессии это не затрагивает.", group))
        elif kind == "non_ru":
            steps.append(CountedStep(f"{ports_phrase(group['ports'], 'Порт', 'Порты')} ({protocols_phrase(group['protocols'])}): "
                                     "адреса не из России — отбрасываются.", group))
        else:
            steps.append(f"Прочие правила: {group['count']} шт. Их смысл смотри в техническом виде.")
    steps.append("Всё остальное — пропускается." if chain.get("policy") == "accept"
                 else "Всё остальное — отбрасывается.")

    print("\nКак проверяется каждое новое входящее подключение")
    print("(сверху вниз, срабатывает первое подходящее):")
    if chain.get("hook") == "prerouting":
        print("  Фильтр стоит до маршрутизации (prerouting), поэтому действует и на порты Docker-контейнеров.")
    for number, text in enumerate(steps, 1):
        shown = short_step(text.group) if STATUS_COMPACT and isinstance(text, CountedStep) else None
        print(textwrap.fill(f"{number}. {shown or text}", width=92, initial_indent="  ", subsequent_indent="     "))
        if shown:
            if text.group["packets"]:
                paint(33, short_counter(text.group))
            else:
                print(short_counter(text.group))
        elif isinstance(text, CountedStep):
            # Счётчик отдельной строкой под пунктом: ненулевой выделен, чтобы было видно, где что-то отбрасывается.
            if text.group["packets"]:
                paint(33, dropped_line(text.group))
            else:
                print(dropped_line(text.group))
            if stats_line(text.group):
                print(stats_line(text.group))
    if not STATUS_COMPACT and any(isinstance(text, CountedStep) for text in steps):
        print(textwrap.fill("Пакет — одно сетевое сообщение: одна попытка подключения состоит из нескольких пакетов. "
                            "Пакеты считаются с последнего применения правил, а статистика адресов хранится 7 дней и "
                            "при применении не сбрасывается.", width=92,
                            initial_indent="  ", subsequent_indent="  "))


import threading
import unicodedata

BOX_ANSI = re.compile(r"\x1b\[[0-9;]*m")
# Управляющие последовательности терминала: CSI («ESC [ …»), OSC («ESC ] … BEL/ST») и одиночные «ESC x».
TERMINAL_ESCAPES = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)?|\x1b[@-_]?")


def clean_text(value):
    # Чужой текст (whois, RIPEstat, PTR, имя процесса) без управляющих последовательностей и символов
    # категорий Cc/Cf (в том числе перевороты направления текста): на экран root попадает только видимое.
    text = TERMINAL_ESCAPES.sub("", str(value))
    return "".join(char for char in text if unicodedata.category(char) not in ("Cc", "Cf"))


def tidy_owner(owner):
    # Название владельца без ссылочной обвязки: «https://www.example.co/» превращается в «example.co».
    return re.sub(r"\bhttps?://(?:www\.)?", "", owner, flags=re.I).replace("/,", ",").rstrip("/ ")


def box_cells(raw):
    # Строка в виде списка (символ, цвет). Цвет хранится как накопленные коды ANSI.
    # Из остального текста убираются любые другие управляющие последовательности: цвет — единственное, что пропускаем.
    cells, color = [], ""
    position = 0
    for found in BOX_ANSI.finditer(raw):
        cells.extend((char, color) for char in clean_text(raw[position:found.start()]))
        code = found.group(0)
        color = "" if code in ("\x1b[0m", "\x1b[m") else color + code
        position = found.end()
    cells.extend((char, color) for char in clean_text(raw[position:]))
    return cells


def box_render(cells):
    out, current = [], ""
    for char, color in cells:
        if color != current:
            if current:
                out.append("\x1b[0m")
            out.append(color)
            current = color
        out.append(char)
    if current:
        out.append("\x1b[0m")
    return "".join(out)


def box_wrap(cells, width):
    # Перенос по пробелам; продолжение строки сдвигается так же, как начало, плюс два пробела.
    if len(cells) <= width:
        return [cells]
    indent = 0
    while indent < len(cells) and cells[indent][0] == " ":
        indent += 1
    indent = min(indent, width // 3)
    pad = [(" ", "")] * (indent + 2)
    lines, rest = [], cells
    while len(rest) > width:
        cut = -1
        for index in range(min(width, len(rest) - 1), indent + 1, -1):
            if rest[index][0] == " ":
                cut = index
                break
        if cut <= 0:
            cut = width
        lines.append(rest[:cut])
        rest = pad + [cell for cell in rest[cut:]][(1 if rest[cut][0] == " " else 0):]
    lines.append(rest)
    return lines


BOX_HEADINGS = (
    "Проверка файлов и команд",
    "Проверка reverse proxy",
    "Профиль сервера",
    "Настройки",
    "Служба и таймер",
    "Загруженные правила",
    "Списки адресов",
    "Как проверяется каждое новое входящее подключение",
    "Технический вид правил",
)


def print_box(title, text, headings=()):
    columns = shutil.get_terminal_size((100, 24)).columns
    limit = max(30, columns - 4)
    entries = []
    for raw in text.replace("\r\n", "\n").replace("\r", "\n").strip("\n").split("\n"):
        raw = raw.rstrip()
        plain = BOX_ANSI.sub("", raw)
        if not plain and entries and entries[-1][0] == "rule":
            continue
        previous = next((item for item in reversed(entries) if item[0] == "rule" or item[1]), None)
        if (headings and plain.startswith(tuple(headings)) and len(plain) <= limit - 4
                and not (previous and previous[0] == "rule")):
            # Заголовок блока становится разделителем; пустая строка перед ним не нужна.
            while entries and entries[-1][0] == "line" and not entries[-1][1]:
                entries.pop()
            entries.append(("rule", plain) if entries else ("line", box_cells(raw)))
            continue
        for part in box_wrap(box_cells(raw), limit):
            entries.append(("line", part))
    if entries and entries[-1][0] == "rule":
        # Разделитель без текста под ним не нужен: оставляем строку как обычную.
        entries[-1] = ("line", box_cells(entries[-1][1]))
    inner = max([len(title) + 2] + [len(item) + (4 if kind == "rule" else 0) for kind, item in entries])
    print("┌─ " + title + " " + "─" * (inner + 2 - len(title) - 3) + "┐")
    for kind, item in entries:
        if kind == "rule":
            print("├─ " + item + " " + "─" * (inner + 2 - len(item) - 3) + "┤")
        else:
            print("│ " + box_render(item) + " " * (inner - len(item)) + " │")
    print("└" + "─" * (inner + 2) + "┘")


def boxed(title, function, headings=()):
    # Выводит всё, что печатает function, в рамке. Если функция спрашивает input(),
    # рамка закрывается до вопроса: приглашение и ответ идут уже без неё.
    def wrapper():
        if not (sys.stdout.isatty() and sys.stdin.isatty()):
            return function()
        import builtins
        import pty
        master, slave = pty.openpty()
        chunks = []

        def reader():
            while True:
                try:
                    data = os.read(master, 65536)
                except OSError:
                    break
                if not data:
                    break
                chunks.append(data)

        thread = threading.Thread(target=reader, daemon=True)
        thread.start()
        sys.stdout.flush()
        state = {"saved": os.dup(1), "done": False}
        os.dup2(slave, 1)

        def finish():
            if state["done"]:
                return
            state["done"] = True
            sys.stdout.flush()
            os.dup2(state["saved"], 1)
            os.close(state["saved"])
            os.close(slave)
            thread.join(timeout=5)
            os.close(master)
            print_box(title, b"".join(chunks).decode("utf-8", "replace"), headings)

        real_input = builtins.input

        def boxed_input(*args, **kwargs):
            finish()
            return real_input(*args, **kwargs)

        builtins.input = boxed_input
        try:
            return function()
        finally:
            builtins.input = real_input
            finish()
    wrapper.__wrapped__ = function
    return wrapper


HIT_SETS = (("scanners", "ss4"), ("scanners", "ss6"), ("non_ru", "sn4"), ("non_ru", "sn6"),
            ("ssh_rate", "sr4"), ("ssh_rate", "sr6"), ("blocklist", "bs4"), ("blocklist", "bs6"))
HIT_RE = re.compile(r"([0-9a-fA-F:.]+) \. (\d+) counter packets (\d+) bytes (\d+)")
PORT_NAMES = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "почта (SMTP)", 53: "DNS", 80: "HTTP", 110: "почта (POP3)",
    143: "почта (IMAP)", 443: "HTTPS", 445: "SMB, общие папки Windows", 587: "почта (SMTP)",
    993: "почта (IMAPS)", 1433: "MS SQL", 1521: "Oracle", 1723: "PPTP VPN", 2375: "Docker без защиты",
    3306: "MySQL", 3389: "RDP, удалённый рабочий стол", 5060: "SIP, телефония", 5432: "PostgreSQL",
    5900: "VNC, удалённый экран", 6379: "Redis", 8080: "HTTP (запасной)", 8443: "HTTPS (запасной)",
    9200: "Elasticsearch", 11211: "Memcached", 27017: "MongoDB",
}


def parse_hits(text):
    """Строки «адрес . порт counter packets N bytes M» из вывода `nft list set`."""
    return [(address, int(port), max(int(packets), 1), int(size)) for address, port, packets, size in HIT_RE.findall(text)]


HIT_AGE_RE = re.compile(r"([0-9a-fA-F:.]+) \. \d+ counter packets \d+ bytes \d+(?: timeout \S+)? expires ([0-9dhms]+)")
HIT_TTL = 7 * 24 * 3600  # срок записи в наборах статистики: с него отсчитывается «возраст» записи
DAY = 24 * 3600


def parse_duration(text):
    """«6d23h59m1s», «259197s», «1d» или «4m31s123ms» (так пишет старый nft) в секунды; непонятное значение даёт None."""
    parts = re.findall(r"(\d+)(ms|[dhms])", text)  # «ms» проверяем раньше «m»: «123ms» не должно развалиться на части
    if not parts or "".join(number + unit for number, unit in parts) != text:
        return None
    # доли секунды отбрасываем: возрасты и остатки в меню считаются целыми секундами
    return sum(int(number) * {"d": 86400, "h": 3600, "m": 60, "s": 1, "ms": 0}[unit] for number, unit in parts)


def format_left(seconds):
    """Остаток времени словами: «2 д 5 ч 7 мин»."""
    days, rest = divmod(int(seconds), 86400)
    hours, rest = divmod(rest, 3600)
    return f"{days} д {hours} ч {rest // 60} мин"


def parse_hit_ages(text):
    """{адрес: возраст самой старой записи в секундах}. Запись не продлевается (правило `add`, а не `update`),
    поэтому возраст = срок набора минус остаток срока: сколько прошло с первого отклонённого пакета."""
    ages = {}
    for address, expires in HIT_AGE_RE.findall(text):
        left = parse_duration(expires)
        if left is not None:
            ages[address] = max(ages.get(address, 0), max(0, HIT_TTL - left))
    return ages


HITS_READ_TIMEOUT = 30  # полный набор (65536 записей) на слабом сервере читается дольше обычных 4 секунд


def set_is_full(text):
    """Набор статистики заполнен: ядро не добавляет новые записи, пока старые не истекут."""
    match = re.search(r"^\s*size (\d+)\s*(?:#.*)?$", text, re.M)
    return bool(match) and int(match.group(1)) > 0 and len(HIT_RE.findall(text)) >= int(match.group(1))


def summarize_hits(rows, top=5):
    by_port, by_source, ports_of = {}, {}, {}
    for address, port, packets, _size in rows:
        by_port[port] = by_port.get(port, 0) + packets
        by_source[address] = by_source.get(address, 0) + packets
        ports_of.setdefault(address, set()).add(port)
    ports = sorted(by_port.items(), key=lambda item: (-item[1], item[0]))[:top]
    sources = sorted(by_source.items(), key=lambda item: (-item[1], item[0]))[:top]
    shown_packets = sum(packets for _port, packets in ports)
    return {"packets": sum(by_port.values()), "sources": len(by_source), "ports": ports,
            "other_ports": len(by_port) - len(ports), "other_packets": sum(by_port.values()) - shown_packets,
            "top_sources": [(address, packets, len(ports_of[address])) for address, packets in sources]}


def port_label(port):
    return PORT_NAMES.get(port, "")


def share(part, total):
    """Доля в целых процентах; настоящая, но малая — «<1%», чтобы строка не казалась пустой."""
    if total <= 0:
        return ""
    percent = round(100 * part / total)
    return "<1%" if part > 0 and percent == 0 else f"{percent}%"


def ports_word(count):
    if count % 100 in range(11, 15):
        return "портов"
    return {1: "порт", 2: "порта", 3: "порта", 4: "порта"}.get(count % 10, "портов")


OWNER_LOOKUPS = 15  # владельца узнаём у стольких самых активных адресов; остальные идут одной строкой
OWNER_WORKERS = 6
OTHER_ADDRESSES = "другие адреса"


def group_by_owner(rows, owner_for):
    """Строки счётчиков -> группы по владельцу: адреса, попытки, три главных порта. Самые активные первыми."""
    groups = {}
    for address, port, packets, _size in rows:
        group = groups.setdefault(owner_for(address), {"addresses": set(), "packets": 0, "by_port": {}})
        group["addresses"].add(address)
        group["packets"] += packets
        group["by_port"][port] = group["by_port"].get(port, 0) + packets
    result = []
    for owner, group in groups.items():
        ports = sorted(group["by_port"].items(), key=lambda item: (-item[1], item[0]))[:3]
        result.append({"owner": owner, "addresses": len(group["addresses"]), "packets": group["packets"],
                       "ports": [port for port, _count in ports]})
    result.sort(key=lambda group: (-group["packets"], group["owner"]))
    return result


def fit_ports(prefix, count, ports, room):
    """«N адр.  порты: 443, 8443» целиком, а если не влезает в room, то с меньшим числом портов."""
    head = f"  {count} адр."
    shown = list(ports)
    while shown:
        text = f"{head}  порты: {', '.join(str(port) for port in shown)}"
        if len(prefix) + len(text) <= room:
            return text
        shown.pop()
    return head


def hits_bar(value, maximum, width=10):
    # Полоска из отдельных палочек (как у индикаторов доступности): width штук через пробел.
    if maximum <= 0 or value <= 0:
        filled = 0
    else:
        filled = max(1, round(width * value / maximum))
    return " ".join(["▮"] * filled + ["▯"] * (width - filled))


def hits_bar_view(value, maximum, width, color):
    bar = hits_bar(value, maximum, width)
    if not color:
        return bar
    filled = bar.count("▮")
    head = " ".join(["▮"] * filled)
    tail = bar[len(head):]
    return tint("32", head, True) + tint("90", tail, True)


SOURCE_LABELS = {
    "skipa_cidr.txt": "СКИПА", "skipa.list": "СКИПА", "antiscanner.list": "антисканер",
    "censys_v4.txt": "Censys", "shodan_v4.txt": "Shodan", "paloaltonetworks_v4.txt": "Palo Alto Networks",
    "shadowserver_v4.txt": "Shadowserver", "driftnet_v4.txt": "Driftnet", "onyphe_v4.txt": "ONYPHE",
    "zoomeye_v4.txt": "ZoomEye", "leakix_v4.txt": "LeakIX", "rapid7_v4.txt": "Rapid7",
    "fofa_v4.txt": "FOFA", "quake_v4.txt": "Quake", "strechoid_v4.txt": "Stretchoid", "extra.txt": "ваш список",
}


def source_label(name):
    if name in SOURCE_LABELS:
        return SOURCE_LABELS[name]
    if name.startswith("custom_"):
        return "свой список"
    match = re.fullmatch(r"asn_(AS\d+)\.cache", name)
    return match.group(1) if match else name


def load_scanner_sources():
    """Копии списков сканеров, сохранённые скриптом: [(подпись, [сети])]. Ошибки чтения пропускаются."""
    files = []
    try:
        files += sorted((DIRECTORY / "scanner-cache").iterdir())
        files += sorted(DIRECTORY.glob("asn_AS*.cache"))
        files.append(DIRECTORY / "extra.txt")
    except OSError:
        pass
    sources = []
    for path in files:
        networks = []
        try:
            for line in path.read_text(encoding="utf-8-sig", errors="replace").splitlines():
                value = line.partition("#")[0].strip()
                if not value:
                    continue
                try:
                    networks.append(ipaddress.ip_network(value, strict=False))
                except ValueError:
                    continue
        except OSError:
            continue
        if networks:
            sources.append((source_label(path.name), networks))
    return sources


def owner_of(address, sources):
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return ""
    found = []
    for label, networks in sources:
        if label not in found and any(network.version == ip.version and ip in network for network in networks):
            found.append(label)
    return ", ".join(found[:2])


def short_host(name):
    labels = [part for part in name.strip(".").split(".") if part]
    if len(labels) <= 2:
        return ".".join(labels)
    keep = 3 if len(labels[-1]) == 2 and labels[-2] in {"co", "com", "net", "org", "ac", "gov"} else 2
    return ".".join(labels[-keep:])


def reverse_name(address):
    """Имя из обратной DNS-записи (домен провайдера), если ответ пришёл быстро."""
    try:
        result = subprocess.run(["getent", "hosts", address], text=True, capture_output=True, timeout=2, check=False)
    except (OSError, subprocess.SubprocessError):
        return ""
    fields = result.stdout.split()
    return short_host(clean_text(fields[1])) if result.returncode == 0 and len(fields) > 1 else ""


OWNER_CACHE_FILE = "owner-cache.json"
OWNER_CACHE_DAYS = 30
OWNER_CACHE_LIMIT = 500
OWNER_CACHE_LOCK = threading.Lock()
OWNER_TEXT_WIDTH = 40


def fetch_ripe(address):
    """Ответ RIPEstat про адрес (номер AS и владелец); пусто, если сеть не ответила."""
    url = f"https://stat.ripe.net/data/prefix-overview/data.json?resource={address}"
    try:
        result = subprocess.run(["curl", "-fsS", "--proto", "=https", "--connect-timeout", "3", "--max-time", "4",
                                 "--max-filesize", str(MAX_OWNER_BYTES), url],
                                text=True, capture_output=True, timeout=6, check=False)
    except (OSError, subprocess.SubprocessError):
        return ""
    return result.stdout if result.returncode == 0 and len(result.stdout) <= MAX_OWNER_BYTES else ""


def parse_ripe_owner(text):
    try:
        asns = json.loads(text)["data"]["asns"]
        first = asns[0]
        holder = clean_text(first["holder"] or "").strip()  # у части AS владелец не указан (null)
        # «ИМЯ-AS-BLOCK - Читаемое название»: показываем читаемую часть
        holder = holder.split(" - ", 1)[1].strip() if " - " in holder and holder.split(" - ", 1)[1].strip() else holder
        if junk_name(holder):
            holder = ""  # токен или ключ вместо названия: показываем только номер AS
        return f"{holder} AS{int(first['asn'])}" if holder else f"AS{int(first['asn'])}"
    except (ValueError, KeyError, IndexError, TypeError, RecursionError):
        return ""


def fetch_whois(address):
    """Запись о блоке адресов у регистратора через RIPEstat; пусто, если сеть не ответила."""
    url = f"https://stat.ripe.net/data/whois/data.json?resource={address}"
    try:
        result = subprocess.run(["curl", "-fsS", "--proto", "=https", "--connect-timeout", "3", "--max-time", "4",
                                 "--max-filesize", str(MAX_OWNER_BYTES), url],
                                text=True, capture_output=True, timeout=6, check=False)
    except (OSError, subprocess.SubprocessError):
        return ""
    return result.stdout if result.returncode == 0 and len(result.stdout) <= MAX_OWNER_BYTES else ""


def junk_name(value):
    """Строка в поле названия, которая названием не является: ключ или токен вместо имени."""
    value = value.strip().rstrip("…")
    # Токен может стоять и после запятой, и с другими знаками вместо «-----» («=====BEGIN», «-- BEGIN TOKEN --»).
    for part in (item.strip() for item in value.split(",")):
        if (re.match(r"[^\w\s]{3,}", part) or re.search(r"\bBEGIN\s+\w*\s*TOKEN\b", part)
                or re.fullmatch(r"[0-9A-Fa-f]{16,}", part)
                or re.fullmatch(r"[A-Za-z0-9+/=]{32,}", part)):  # без «-» и «_»: длинные имена сетей через дефис настоящие
            return True
    return False


def parse_whois_owner(text):
    """(название, страна) из первой записи; у регистраторов поля называются по-разному."""
    try:
        fields = {}
        for item in json.loads(text)["data"]["records"][0]:
            fields.setdefault(clean_text(item["key"]).lower(), clean_text(item["value"]).strip())
    except (ValueError, KeyError, IndexError, TypeError, RecursionError):
        return "", ""
    # В descr у RIPE часто стоит адрес улицы («11 Hanbury St»): такое не берём, остаётся netname.
    if fields.get("descr", " ")[:1].isdigit():
        fields.pop("descr")
    # Часть регистраторов кладёт в название мусор («-----BEGIN TOKEN-----0583…»): такое тоже не берём.
    for key in [key for key, value in fields.items() if key in ("descr", "orgname", "owner", "netname") and junk_name(value)]:
        fields.pop(key)
    name = next((fields[key] for key in ("descr", "orgname", "owner", "netname") if fields.get(key)), "")
    country = fields.get("country", "").strip()
    return name, country if re.fullmatch(r"[A-Za-z]{2}", country) else ""


def fetch_rdap(address):
    """Запись о блоке адресов через RDAP (rdap.org сам отправляет запрос нужному региональному регистратору)."""
    url = f"https://rdap.org/ip/{address}"
    try:
        result = subprocess.run(["curl", "-fsS", "-L", "--max-redirs", "3", "--proto", "=https", "--proto-redir", "=https",
                                 "--connect-timeout", "3", "--max-time", "5", "--max-filesize", str(MAX_OWNER_BYTES),
                                 "-H", "Accept: application/rdap+json", url],
                                text=True, capture_output=True, timeout=8, check=False)
    except (OSError, subprocess.SubprocessError):
        return ""
    return result.stdout if result.returncode == 0 and len(result.stdout) <= MAX_OWNER_BYTES else ""


def parse_rdap_owner(text):
    """(название, страна) из ответа RDAP: имя организации-владельца (registrant), иначе название блока."""
    try:
        data = json.loads(text)
        if not isinstance(data, dict):
            return "", ""
        name = ""
        for entity in data.get("entities") or []:
            if "registrant" not in (entity.get("roles") or []):
                continue  # контакты («Abuse», «Technical») названием владельца не считаются
            card = entity.get("vcardArray") or []
            for field in (card[1] if len(card) > 1 else []):
                if field and field[0] == "fn" and isinstance(field[3], str):
                    candidate = clean_text(field[3]).strip()
                    name = name or ("" if junk_name(candidate) else candidate)
        fallback = clean_text(str(data.get("name") or "")).strip()
        name = name or ("" if junk_name(fallback) else fallback)
        country = clean_text(str(data.get("country") or "")).strip()
        return name, country if re.fullmatch(r"[A-Za-z]{2}", country) else ""
    except (ValueError, KeyError, IndexError, TypeError, AttributeError, RecursionError):
        return "", ""


def lookup_owner(address):
    """Владелец адреса по RIPEstat; ответ запоминается на 30 дней. Любой сбой даёт пустую строку."""
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return ""
    if not ip.is_global:
        return ""
    path = DIRECTORY / OWNER_CACHE_FILE
    cache = {}
    try:
        loaded = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(loaded, dict):
            cache = loaded
    except (OSError, ValueError, RecursionError):
        pass
    now = int(datetime.datetime.now().timestamp())
    entry = cache.get(address)
    if isinstance(entry, list) and len(entry) == 2 and isinstance(entry[1], int) \
            and now - entry[1] < OWNER_CACHE_DAYS * 86400 and isinstance(entry[0], str) \
            and not junk_name(entry[0].split(",", 1)[0]):  # запись с мусором вместо имени (до 1.11.1) спрашиваем заново
        return tidy_owner(clean_text(entry[0]))
    answer = fetch_ripe(address) or fetch_ripe(address)  # при сбое сети или лимите RIPEstat пробуем ещё раз
    owner = parse_ripe_owner(answer)
    from_ripe = bool(owner)
    if not owner and answer:
        # сеть не анонсируется (нет номера AS) или RIPEstat не знает адрес: берём название блока у регистратора
        name, country = parse_whois_owner(fetch_whois(address))
        owner = ", ".join(part for part in (name[:OWNER_TEXT_WIDTH], country) if part) if name else ""
    if not owner:
        # RIPEstat не помог (молчит или не знает адрес): RDAP — независимый источник со всех регистраторов
        name, country = parse_rdap_owner(fetch_rdap(address))
        owner = ", ".join(part for part in (name[:OWNER_TEXT_WIDTH], country) if part) if name else ""
    if from_ripe:
        # название из записи блока (регистратор) точнее владельца AS: берём его, если оно есть
        name, country = parse_whois_owner(fetch_whois(address))
        holder, _, asn = owner.rpartition(" ")
        if not name and len(owner) > OWNER_TEXT_WIDTH:
            owner = holder[:max(8, OWNER_TEXT_WIDTH - len(asn) - 2)].rstrip(" ,-") + "… " + asn
        if name and name.isupper() and holder:
            name = holder  # «MSFT», «NET-V4-…»: технический код сети, понятнее название владельца AS
        if name:
            tail = ", ".join(part for part in (country, asn) if part)
            room = OWNER_TEXT_WIDTH - len(tail) - 2
            if len(name) > room:
                name = name[:max(8, room - 1)].rstrip(" ,-") + "…"
            owner = f"{name}, {tail}"
    if owner:
        with OWNER_CACHE_LOCK:
            try:  # запросы идут параллельно: перед записью перечитываем файл, чтобы не потерять чужие записи
                loaded = json.loads(path.read_text(encoding="utf-8"))
                cache = loaded if isinstance(loaded, dict) else cache
            except (OSError, ValueError, RecursionError):
                pass
            owner = tidy_owner(owner)
            cache[address] = [owner, now]
            fresh = sorted(cache.items(), key=lambda item: -item[1][1] if isinstance(item[1], list)
                           and len(item[1]) == 2 and isinstance(item[1][1], int) else 0)[:OWNER_CACHE_LIMIT]
            try:
                write_text_atomic(path, json.dumps(dict(fresh), ensure_ascii=False))
            except OSError:
                pass
    return tidy_owner(owner)


def screen_columns():
    """Ширина настоящего терминала (вывод внутри рамки идёт через pty, поэтому берём stderr или stdin)."""
    for fd in (2, 0, 1):
        try:
            columns = os.get_terminal_size(fd).columns
        except OSError:
            continue
        if columns > 0:
            return columns
    try:
        return max(20, int(os.environ.get("COLUMNS", "")))
    except ValueError:
        return 100


COMPACT_BELOW = 100


HITS_HEADINGS = ("Сканеры и сети ведомств", "Из других стран", "Превысили лимит SSH", "Из списка blocklist.de", "Перебор на SSH", "Чего здесь нет")


def resolve_owners(addresses, kind, sources):
    """{адрес: владелец}: списки сканеров, затем RIPEstat (с кэшем), затем DNS. Запросы идут параллельно,
    любой сбой даёт «неизвестно»."""
    def one(address):
        try:
            owner = owner_of(address, sources) if kind == "scanners" else ""
            return owner or lookup_owner(address) or reverse_name(address) or "неизвестно"
        except Exception:
            return "неизвестно"
    if not addresses:
        return {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=OWNER_WORKERS) as pool:
        return dict(zip(addresses, pool.map(one, addresses)))


def ssh_port_under_geofilter():
    """Порт SSH стоит среди портов геофильтра (установщик это допускает с предупреждением)."""
    try:
        geo_ports, _, _ = configured_ports()
        return bool(set(ssh_ports()) & set(geo_ports))
    except (OSError, ValueError):
        return False


def show_hits():
    color = menu_color()
    columns = screen_columns()
    compact = columns < COMPACT_BELOW

    def say(text):  # длинные пояснения переносятся по ширине экрана (рамка оставляет columns - 4)
        print(textwrap.fill(text, width=max(30, columns - 4)))

    print()
    say("Кто стучится: попытки подключения, которые файрвол отклонил. "
        "Счёт идёт с включения статистики, данные хранятся до 7 дней.")
    groups = (("scanners", "Сканеры и сети ведомств (любые порты)"),
              ("non_ru", "Из других стран (на защищённых портах)"),
              ("ssh_rate", "Превысили лимит SSH (слишком частые новые подключения)"))
    collected = {"scanners": [], "non_ru": [], "ssh_rate": [], "blocklist": []}
    ages = {"scanners": {}, "non_ru": {}, "ssh_rate": {}, "blocklist": {}}
    ssh_stats = False
    bl_stats = False
    full = set()
    sources = load_scanner_sources()
    seen = False
    slow = []

    def read_set(item):
        return probe_output("nft", "-n", "list", "set", "inet", "fw", item[1],
                            timeout=HITS_READ_TIMEOUT, on_timeout=None)

    with concurrent.futures.ThreadPoolExecutor(max_workers=len(HIT_SETS)) as pool:
        answers = list(pool.map(read_set, HIT_SETS))  # параллельно: самый долгий ответ, а не сумма
    for (kind, name), text in zip(HIT_SETS, answers):
        if text is None:
            slow.append(name)
        elif text:
            seen = True
            ssh_stats = ssh_stats or kind == "ssh_rate"
            bl_stats = bl_stats or kind == "blocklist"
            collected[kind].extend(parse_hits(text))
            for address, age in parse_hit_ages(text).items():
                ages[kind][address] = max(ages[kind].get(address, 0), age)
            if set_is_full(text):
                full.add(kind)
    oldest = max((age for group in ages.values() for age in group.values()), default=None)
    if oldest is not None:
        say("Общего сброса нет: каждая запись хранится 7 дней с первого отклонённого пакета. "
            f"Самая старая сотрётся через {format_left(max(0, HIT_TTL - oldest))}.")
    if slow:
        print()
        say(f"Часть статистики не прочитана ({', '.join(slow)}): nft не ответил за {HITS_READ_TIMEOUT} с. "
            "Блокировка от этого не зависит, откройте экран позже.")
    if not seen and slow:
        show_ssh_attempts(say)
        return
    if not seen:
        print()
        say("Статистика не ведётся: правила загружены без неё (старая версия nft или ядра) или ещё не обновлены.")
        say("Примените правила заново: «Проверить и применить правила» → «Применить правила и включить таймер».")
        show_ssh_attempts(say)
        return
    if not any(collected.values()) and not slow:
        print()
        say("Пока никого: статистика включена, но отклонённых попыток ещё нет. Загляните позже.")
    for kind, title in groups:
        rows = collected[kind]
        if not rows:
            if kind == "ssh_rate" and ssh_stats:
                print(f"\n{title.split(' (')[0]}")
                say("Пока никто не превысил порог новых подключений.")
            continue
        summary = summarize_hits(rows)
        print(f"\n{title}")
        print(f"Отклонено пакетов: {summary['packets']}, с разных адресов: {summary['sources']}")
        if ages[kind]:
            fresh = sum(1 for age in ages[kind].values() if age < DAY)
            say(f"Из них впервые замечены за последние сутки: {fresh} адр. (остальные стучатся дольше: это постоянный фон).")
        if kind in full:
            say("Внимание: место для статистики закончилось. Новые адреса и порты не записываются, "
                "пока старые записи не устареют (до 7 дней). Блокировка при этом работает как обычно.")
        say("Куда стучатся (число — сколько раз отклонена попытка на этот порт, % — доля от всех попыток):")
        biggest = summary["ports"][0][1]
        for port, packets in summary["ports"]:
            label = port_label(port)
            if compact:
                room = columns - 4 - 32 - 2
                label = label if len(label) <= room else label[:max(0, room - 1)].rstrip(" ,") + "…" if room > 1 else ""
                print(f"  {port:>5}  {hits_bar_view(packets, biggest, 6, color)}  {packets:>5} "
                      f"{share(packets, summary['packets']):>4}" + (f"  {label}" if label else ""))
            else:
                print(f"  {port:>5}  {hits_bar_view(packets, biggest, 10, color)}  {packets:>6} "
                      f"{share(packets, summary['packets']):>4}" + (f"  {label}" if label else ""))
        if summary["other_ports"]:
            # Остальное одной строкой без полоски: так сумма строк равна числу пакетов и видно, куда ушла масса
            name = f"ещё {summary['other_ports']} {ports_word(summary['other_ports'])}"
            gap = 5 + 2 + len(hits_bar(0, 1, 6 if compact else 10))
            print(f"  {name:<{gap}}  {summary['other_packets']:>{5 if compact else 6}} "
                  f"{share(summary['other_packets'], summary['packets']):>4}")
        by_address = {}
        for address, _port, packets, _size in rows:
            by_address[address] = by_address.get(address, 0) + packets
        busiest = [address for address, _packets in sorted(by_address.items(), key=lambda item: (-item[1], item[0]))]
        owner_of_address = resolve_owners(busiest[:OWNER_LOOKUPS], kind, sources)
        owner_groups = group_by_owner(rows, lambda address: owner_of_address.get(address, OTHER_ADDRESSES))
        named = [group for group in owner_groups if group["owner"] != OTHER_ADDRESSES]
        rest = [group for group in owner_groups if group["owner"] == OTHER_ADDRESSES]
        shown = named[:5] + rest
        say("По владельцам (попыток, адресов, чаще всего порты):")
        biggest = max(group["packets"] for group in (named[:5] or shown))  # «другие адреса» масштаб не задают
        owner_width = min(40, max(len(group["owner"]) for group in shown))
        for group in shown:
            owner = group["owner"] if len(group["owner"]) <= owner_width else group["owner"][:owner_width - 1].rstrip() + "…"
            leftover = group["owner"] == OTHER_ADDRESSES  # без полоски: сумма остатка не сравнима с владельцами
            if compact:
                room = columns - 4
                print("  " + (owner if len(owner) <= room - 2 else owner[:room - 3].rstrip() + "…"))
                prefix = f"    {hits_bar(group['packets'], biggest, 6)} {group['packets']:>5}"
                tail = fit_ports(prefix, group["addresses"], group["ports"], room)
                bar = " " * len(hits_bar(0, 1, 6)) if leftover else hits_bar_view(group["packets"], biggest, 6, color)
                print(f"    {bar} {group['packets']:>5}{tail}")
            else:
                prefix = f"  {owner:<{owner_width}}  {hits_bar(group['packets'], biggest, 8)} {group['packets']:>6}"
                tail = fit_ports(prefix, group["addresses"], group["ports"], 10 ** 6)
                bar = " " * len(hits_bar(0, 1, 8)) if leftover else hits_bar_view(group["packets"], biggest, 8, color)
                print(f"  {owner:<{owner_width}}  {bar} {group['packets']:>6}{tail}")
        say("Самые активные адреса (попыток, на сколько портов стучался):")
        biggest = summary["top_sources"][0][1]
        owners = [owner_of_address.get(address, "неизвестно") for address, _p, _c in summary["top_sources"]]
        width = min(39, max(len(address) for address, _p, _c in summary["top_sources"]))
        owner_width = min(40, max(len(owner) for owner in owners))
        owners = [owner if len(owner) <= owner_width else owner[:owner_width - 1].rstrip() + "…" for owner in owners]
        for (address, packets, count), owner in zip(summary["top_sources"], owners):
            if compact:
                # узкий экран: адрес, полоска и число в первой строке, владелец под ними
                extra = f"  портов: {count}" if count > 1 else ""
                print(f"  {address:<{width}}  {hits_bar_view(packets, biggest, 6, color)} {packets:>5}{extra}")
                room = columns - 4 - 4
                print("    " + (owner if len(owner) <= room else owner[:room - 1].rstrip() + "…"))
            else:
                print(f"  {address:<{width}}  {owner[:owner_width]:<{owner_width}}  "
                      f"{hits_bar_view(packets, biggest, 8, color)} {packets:>6}  портов: {count}")
    if bl_stats:
        print("\nИз списка blocklist.de")
        if collected["blocklist"]:
            summary = summarize_hits(collected["blocklist"])
            say(f"Из списка blocklist.de попыток на SSH: {summary['packets']}, адресов: {summary['sources']}")
        else:
            say("Список blocklist.de включён, пока никто из него не стучался на порты SSH.")
        password_note = blocklist_password_note()
        if password_note:
            say("Вход по паролю на этом сервере отключён, поэтому список защищает дополнительно: подбор паролей здесь всё равно не сработает.")
    attempts_shown = show_ssh_attempts(say)
    ssh_geo = ssh_port_under_geofilter()
    print("\nЧего здесь нет")
    if attempts_shown:
        if ssh_geo:
            say("Попытки входа по SSH взяты из журнала sshd (блок «Перебор на SSH»), а не из файрвола: порт SSH стоит в геофильтре, "
                "поэтому отклонённые подключения из других стран видны выше, в блоке «Из других стран».")
        else:
            say("Попытки входа по SSH взяты из журнала sshd (блок «Перебор на SSH»), а не из файрвола: порт SSH он не фильтрует по странам.")
    if ssh_stats:
        say("В блоке «Превысили лимит SSH» только адреса, которые превысили порог новых подключений. "
            "Медленный подбор паролей ниже порога сюда не попадает: смотрите журнал sshd.")
    elif not attempts_shown:
        if ssh_geo:
            say("Попытки входа по SSH с российских адресов сюда не попадают (смотрите журнал sshd): порт SSH стоит в геофильтре, "
                "поэтому отклонённые подключения из других стран видны выше, в блоке «Из других стран». "
                "Если включить ограничение частоты SSH, адреса, превысившие порог, появятся здесь.")
        else:
            say("Попытки входа по SSH сюда не попадают: порт SSH файрвол по странам не фильтрует (смотрите журнал sshd). "
                "Если включить ограничение частоты SSH, адреса, превысившие порог, появятся здесь.")
        if bl_stats:
            say("Адреса из списка blocklist.de на SSH отсекаются: их считает блок «Из списка blocklist.de».")
    say("Считаются отдельные пакеты, а не подключения: один сканер может прислать несколько пакетов на один порт.")


STATUS_COMPACT = False
STATUS_SECTIONS = ("Проверка файлов и команд", "Проверка reverse proxy", "Профиль сервера", "Настройки", "Служба и таймер",
                   "Загруженные правила", "Списки адресов", "Как проверяется каждое новое входящее подключение",
                   "Технический вид правил")


def compact_status(text):
    # Из подробного текста статуса оставляет то, что важно сразу: замечания, включённое, ближайшее обновление, правила.
    blocks = []
    kept = []
    section = None
    heading = ""
    good = {"загружена", "включён", "активен", "успешно"}

    def flush():
        if section and (kept or section == "Как проверяется каждое новое входящее подключение"):
            blocks.append([heading] + kept)

    for raw in text.splitlines():
        plain = BOX_ANSI.sub("", raw).strip()
        name = next((item for item in STATUS_SECTIONS if plain.startswith(item)), None)
        if name:
            flush()
            section, heading, kept = name, raw, []
            continue
        if not plain or section is None:
            continue
        if section == "Проверка файлов и команд":
            if plain.startswith(("ПРОВЕРЬ", "Внимание")):
                kept.append(raw)
        elif section == "Проверка reverse proxy":
            if plain.startswith("Внимание"):
                kept.append(raw)
        elif section == "Профиль сервера":
            if kept or plain.startswith("Расхождения с настройками:"):
                kept.append(raw)
        elif section == "Настройки":
            if "←" in plain or not re.match(r"\w+ \.{2,}", plain):
                kept.append(raw)
        elif section == "Служба и таймер":
            label, _, value = plain.partition(" — ")
            if label.startswith(("Последнее обновление", "Следующее обновление")) or not value or value not in good:
                kept.append(raw)
        elif section in ("Загруженные правила", "Как проверяется каждое новое входящее подключение"):
            kept.append(raw)
    flush()
    lines = []
    for block in blocks:
        lines.extend(["", *block])
    lines.extend(["", "Подробно (проверка файлов, списки адресов, профиль сервера): fw-menu → 1 → 5"])
    return "\n".join(lines).strip("\n") + "\n"


def short_step(group):
    # Короткая формулировка правила для компактного статуса (None — оставить подробный текст).
    ports = ", ".join(group.get("ports") or [])
    kind = group["kind"]
    if kind == "api_lock":
        return f"Порт управления {ports}: только допущенные адреса"
    if kind == "scanners":
        return "Сканеры и сети ведомств: блокируются на всех портах"
    if kind == "blocklist":
        return f"SSH, порт {ports}: адреса из blocklist.de блокируются"
    if kind == "ssh_rate":
        return f"SSH, порт {ports}: {rate_phrase(group['rate'])} с одного адреса"
    if kind == "non_ru":
        return f"Порт {ports}: адреса не из России блокируются"
    return None


def short_counter(group):
    count = group.get("addresses")
    if count is None:
        return f"     отброшено пакетов: {group['packets']}"
    return f"     отброшено за 7 дней: {count} {addresses_word(count)}"


def show_status(compact=False):
    # Сначала собирается весь экран, потом сверху печатается итог: одна строка, по которой видно, всё ли в порядке.
    problems = []
    real_tty = sys.stdout.isatty()

    class Buffer(io.StringIO):
        def isatty(self):
            return real_tty

    buffer = Buffer()
    completed = False
    global STATUS_COMPACT
    try:
        STATUS_COMPACT = compact
        with contextlib.redirect_stdout(buffer):
            status_body(problems)
        completed = True
    finally:
        STATUS_COMPACT = False
        if completed:
            if problems:
                paint(min(code for code, _ in problems), f"ИТОГ: ЕСТЬ ЗАМЕЧАНИЯ ({len(problems)})")
                for code, message in problems:
                    paint(code, f"  ! {message}")
            else:
                paint(32, "ИТОГ: ВСЁ В ПОРЯДКЕ — файлы на месте, правила загружены, таймер активен, расхождений нет")
            print()
        sys.stdout.write(compact_status(buffer.getvalue()) if compact and completed else buffer.getvalue())


def status_body(problems):
    print("Проверка файлов и команд")
    for name in ("fw.conf", "asn.txt", "extra.txt", "trusted.txt", "update-fw.sh"):
        path = DIRECTORY / name
        present = path.is_file()
        if name == "update-fw.sh":
            present = present and os.access(path, os.X_OK)
        print(f"  {'OK' if present else 'ПРОВЕРЬ'} {path}")
        if not present:
            problems.append((31, f"нет файла {path}"))
    for name in ("nft", "curl", "systemctl"):
        print(f"  {'OK' if shutil.which(name) else 'ПРОВЕРЬ'} {name}")
        if not shutil.which(name):
            problems.append((31, f"нет команды {name}"))
    print(f"  Доверенных адресов и подсетей — {len(set(trusted_networks()))}")
    if trusted_names():
        print(f"  Доверенных DDNS-адресов — {len(trusted_names())} (IP подставляется при каждом обновлении)")
    warn_old_trusted()
    if not STATUS_COMPACT:  # в коротком виде этот блок не показывается, значит docker, ss и nsenter запускать незачем
        warn_reverse_proxy()
    findings = show_profile() or []
    if findings:
        problems.append((33, f"расхождения с настройками: {len(findings)} (подробности в блоке «Профиль сервера»)"))
    script = ('source "$1/fw.conf"; [ -f "$1/local.conf" ] && source "$1/local.conf"; '
              'printf "%s\n%s\n%s\n%s\n%s\n%s\n" "${LAN_ALLOW-}" "${CONFIRM_TIMEOUT:-60}" "${MAX_GROWTH:-3}" "${MIN_KEEP:-0.2}" "${MAX_CACHE_DAYS:-14}" "${SSH_RATE_LIMIT:-0}"')
    values = probe_output("bash", "-c", script, "fw-menu", str(DIRECTORY)).splitlines()
    if len(values) == 6:
        ssh_rate = int(values[5]) if values[5].isdigit() else 0
        print("\nНастройки")
        not_default = "не по умолчанию"
        blocklist_on = blocklist_setting()
        for name, shown, note in (
                ("LAN_ALLOW", values[0] or "выключено", ""),
                ("SSH_RATE_LIMIT", f"{ssh_rate} в минуту" if ssh_rate else "выключено", "включено" if ssh_rate else ""),
                ("BLOCKLIST_SSH", "включено" if blocklist_on else "выключено", blocklist_password_note() if blocklist_on else not_default),
                ("CONFIRM_TIMEOUT", f"{values[1]} с", not_default if values[1] != "60" else ""),
                ("MAX_GROWTH", values[2], not_default if values[2] != "3" else ""),
                ("MIN_KEEP", values[3], not_default if values[3] != "0.2" else ""),
                ("MAX_CACHE_DAYS", values[4], not_default if values[4] != "14" else "")):
            line = f"  {name} ".ljust(24, ".") + f" {shown}" + (f"   ← {note}" if note else "")
            if note == not_default:
                paint(33, line)
            else:
                print(line)
        if ssh_rate and "ssh-rate" not in probe_output("nft", "list", "chain", "inet", "fw", "input"):
            print(textwrap.fill("Ограничение частоты SSH настроено, но правило ещё не загружено. "
                                "Примени правила: «Проверить и применить правила».", width=92))
            problems.append((33, "лимит SSH настроен, но правило ещё не загружено: примени правила"))
        admin_warning = ssh_admin_warning(ssh_rate) if ssh_rate else ""
        if admin_warning:
            paint(31, admin_warning)
            problems.append((31, "адрес твоего подключения не в доверенных: лимит SSH может заблокировать тебя"))

    print("\nСлужба и таймер", flush=True)
    service = systemd_properties("fw-update.service", "LoadState", "UnitFileState", "Result")
    loaded = {"loaded": "загружена", "not-found": "отсутствует",
              "masked": "заблокирована", "error": "ошибка загрузки"}.get(service.get("LoadState"), "нет данных")
    result = service.get("Result")
    if service.get("LoadState") != "loaded":
        result = None  # у отсутствующей службы systemd тоже отдаёт Result=success
    elif result == "success" and last_result() == "error":
        result = "failed"
    last_update = "успешно" if result == "success" else "завершилось с ошибкой" if result else "нет данных"
    last_warn = result == "success" and last_result() == "warn"
    if last_warn:
        last_update = "прошло с замечаниями (смотри «Журнал ошибок»)"
        problems.append((33, "последнее обновление прошло с замечаниями: смотри «Журнал ошибок»"))
    print(f"Служба обновления — {loaded}")
    print(f"Последнее обновление — {last_update}")
    if result and result != "success":
        problems.append((31, "последнее обновление завершилось с ошибкой: смотри «Журнал ошибок»"))
    print(f"Запуск службы при загрузке сервера — {unit_startup_status(service.get('UnitFileState'))}")
    timer = show_schedule_status()
    if timer.get("ActiveState") in ("inactive", "failed", "deactivating"):
        problems.append((33, "таймер обновления не активен: списки не обновляются"))
    watchdog = systemd_properties("fw-watchdog.timer", "LoadState", "ActiveState")
    if watchdog.get("LoadState") == "not-found":
        print("Сторож правил — не установлен")
        problems.append((33, "сторож правил не установлен: обнови скрипт (fw-menu → 5 → 2)"))
    elif watchdog.get("LoadState") == "loaded":
        if watchdog.get("ActiveState") == "active":
            print("Сторож правил — активен")
        else:
            print("Сторож правил — неактивен")
            problems.append((33, "сторож правил не запущен: systemctl enable --now fw-watchdog.timer"))
    print("\nЗагруженные правила (счётчики с момента последнего применения правил)", flush=True)
    try:
        table = subprocess.run(["nft", "-j", "list", "table", "inet", "fw"],
                               text=True, errors="replace", capture_output=True, check=False, timeout=10)
    except (OSError, subprocess.TimeoutExpired) as error:
        print(f"Не удалось выполнить nft: {error}")
        problems.append((31, "nft недоступен: загруженные правила проверить нельзя"))
        return
    if table.returncode:
        print(table.stderr.strip() or "Таблица inet fw пока не загружена.")
        problems.append((33, "правила ещё не загружены: «Проверить и применить правила»"))
        return
    try:
        explain_rules(json.loads(table.stdout)["nftables"])
    except (AttributeError, KeyError, StopIteration, TypeError, ValueError):
        print("Не удалось разобрать правила, ниже технический вид.", flush=True)
        print(probe_output("nft", "-t", "list", "chain", "inet", "fw", "input"))
        problems.append((33, "правила не удалось разобрать: смотри технический вид ниже"))
        return
    print("\nТехнический вид правил: nft list table inet fw")


def show_status_short():
    show_status(compact=True)


def settings_paths():
    return [(name, DIRECTORY / name) for name in SETTING_FILES] + [("schedule.conf", SCHEDULE_FILE)]


def save_settings(destination):
    destination.mkdir(mode=0o700)
    for name, path in settings_paths():
        if path.is_file():
            shutil.copy2(path, destination / name)
    # Метка полной копии: без неё restore_settings ничего не удаляет.
    (destination / ".complete").write_text("1\n")


def keep_overwritten(path, name, holder):
    """Кладёт копию файла, который откат сейчас заменит или удалит, в .rolled-back-<время>."""
    if holder.get("dir") is None:
        holder["dir"] = DIRECTORY / (".rolled-back-" + datetime.datetime.now().strftime("%Y%m%d-%H%M%S"))
        holder["dir"].mkdir(mode=0o700, exist_ok=True)
    shutil.copy2(path, holder["dir"] / name)


def prune_rolled_back(keep=5):
    old = sorted(item for item in DIRECTORY.glob(".rolled-back-*") if item.is_dir() and not item.is_symlink())
    for item in old[:-keep]:
        shutil.rmtree(item, ignore_errors=True)


def restore_settings(source):
    changed = []
    holder = {"dir": None}
    # Копия без метки (нет каталога, оборвана запись, состояние от старой версии)
    # не говорит, каких файлов не было: в этом случае настройки не трогаем.
    if not (source / ".complete").is_file():
        print(f"Копия настроек {source} неполная или отсутствует — настройки оставлены как есть.")
        return changed
    for name, path in settings_paths():
        saved = source / name
        if saved.is_file():
            if not path.is_file() or path.read_bytes() != saved.read_bytes():
                if path.is_file():
                    with contextlib.suppress(OSError):
                        keep_overwritten(path, name, holder)
                path.parent.mkdir(parents=True, exist_ok=True)
                fd, temp = tempfile.mkstemp(prefix=".fw-restore-", dir=path.parent)
                os.close(fd)
                try:
                    shutil.copy2(saved, temp)
                    os.replace(temp, path)
                finally:
                    Path(temp).unlink(missing_ok=True)
                changed.append(str(path))
        elif path.exists():
            if path.is_file():
                with contextlib.suppress(OSError):
                    keep_overwritten(path, name, holder)
            path.unlink()
            changed.append(str(path) + " (удалён)")
    if holder["dir"] is not None:
        print(f"Твои правки до отката сохранены в {holder['dir']}.")
        with contextlib.suppress(OSError):
            prune_rolled_back()
    return changed


def save_confirmed_settings():
    confirmed = DIRECTORY / "confirmed"
    staged = DIRECTORY / ".confirmed-new"
    previous = DIRECTORY / ".confirmed-old"
    if previous.exists() and not confirmed.exists():
        os.replace(previous, confirmed)
    if staged.exists():
        shutil.rmtree(staged)
    save_settings(staged)
    if previous.exists():
        shutil.rmtree(previous)
    if confirmed.exists():
        os.replace(confirmed, previous)
    os.replace(staged, confirmed)
    if previous.exists():
        shutil.rmtree(previous)


def drop_state(state):
    """Убирает каталог отката: переименование атомарно, а удаление уже не похоже на каталог отката."""
    import time
    gone = state.with_name(f".fw-gone-{time.time_ns()}")
    try:
        os.rename(state, gone)
    except OSError:
        shutil.rmtree(state, ignore_errors=True)
        return
    shutil.rmtree(gone, ignore_errors=True)


def rollback_rules(token, locked=False):
    state = DIRECTORY / (".rollback-" + token)
    if not state.is_dir():
        return
    fd = None if locked else os.open(DIRECTORY / ".apply.lock", os.O_CREAT | os.O_RDWR, 0o600)
    try:
        # Меню держит lock до решения; отдельный процесс таймера ждёт здесь.
        if fd is not None:
            fcntl.flock(fd, fcntl.LOCK_EX)
        if not state.is_dir():
            return
        if not any(state.iterdir()):
            drop_state(state)
            print("Каталог отката пуст (применение оборвалось в самом начале): правила и снимок не тронуты.")
            return
        if (state / ".incomplete").exists():
            # Применение оборвалось до снимка правил: в nft и в fw.nft ничего не менялось, их не трогаем.
            settings = state / "settings"
            changed = restore_settings(settings) if (settings / ".complete").is_file() else []
            drop_state(state)
            print("Применение не дошло до смены правил: правила и снимок не тронуты.")
            if changed:
                print("Возвращены настройки: " + ", ".join(changed))
            return
        settings_source = DIRECTORY / "confirmed"
        if not settings_source.is_dir():
            settings_source = DIRECTORY / ".confirmed-old"
        if not settings_source.is_dir():
            settings_source = state / "settings"
        old = state / "active.nft"
        if old.exists():
            subprocess.run(["nft", "-f", str(old)], check=True)
        elif quiet("nft", "list", "table", "inet", "fw"):
            subprocess.run(["nft", "delete", "table", "inet", "fw"], check=True)
        # Отметка ставится до переноса: если откат оборвался после него, повтор не примет возвращённый файл за отсутствующий.
        for name in ("fw.nft", "geo.count", "geo.addrs", "last-result"):
            saved, mark = state / name, state / (".restored-" + name)
            if saved.exists():
                mark.touch()
                os.replace(saved, DIRECTORY / name)
            elif not mark.exists():
                (DIRECTORY / name).unlink(missing_ok=True)
        changed = restore_settings(settings_source)
        (DIRECTORY / "fw.nft.pending").unlink(missing_ok=True)
        (DIRECTORY / "geo.count.pending").unlink(missing_ok=True)
        (DIRECTORY / "geo.addrs.pending").unlink(missing_ok=True)
        drop_state(state)
        print("Правила и снимок восстановлены.")
        if changed:
            print("Возвращены настройки: " + ", ".join(changed))
    finally:
        if fd is not None:
            os.close(fd)


def clear_stale_rollbacks():
    """Откатывает незавершённые прошлые применения. False — что-то осталось, начинать новое нельзя."""
    for leftover in [*DIRECTORY.glob(".fw-gone-*"), *DIRECTORY.glob(".fw-staging-*")]:
        shutil.rmtree(leftover, ignore_errors=True)  # хвосты прерванных удалений и подготовки: на правила не влияют
    names = [item for item in DIRECTORY.glob(".rollback-*")
             if item.is_dir() and re.fullmatch(r"[0-9a-f]{32}", item.name[len(".rollback-"):])]
    # Сначала самое новое: самое старое хранит состояние до всех незавершённых применений и откатывается последним.
    for item in sorted(names, key=lambda path: path.stat().st_mtime, reverse=True):
        token = item.name[len(".rollback-"):]
        print("Найдено незавершённое прошлое применение, возвращаю прежние правила.")
        try:
            rollback_rules(token, locked=True)
        except (OSError, subprocess.CalledProcessError) as error:
            print(f"Не удалось откатить прошлое применение: {error}")
            return False
        if item.exists():
            print("Каталог прошлого применения остался на месте.")
            return False
    return True


def confirm_timeout():
    script = ('source "$1/fw.conf"; [ -f "$1/local.conf" ] && source "$1/local.conf"; '
              'printf "%s" "${CONFIRM_TIMEOUT:-60}"')
    value = probe_output("bash", "-c", script, "fw-menu", str(DIRECTORY)).strip()
    if not (value.isascii() and value.isdigit()) or not 1 <= int(value) <= 3600:
        raise ValueError("CONFIRM_TIMEOUT должен быть числом секунд от 1 до 3600")
    return int(value)


def paint(code, text, stream=None):
    stream = stream or sys.stdout
    if stream.isatty() and not os.environ.get("NO_COLOR"):
        print(f"\033[{code}m{text}\033[0m", file=stream)
    else:
        print(text, file=stream)


def last_result():
    try:
        return (DIRECTORY / "last-result").read_text().strip()
    except OSError:
        return ""


def health_check():
    """Одна строка «ok|warn|error: причина» и код выхода 0/1/2 — для мониторинга."""
    if not quiet("nft", "-t", "list", "table", "inet", "fw"):
        print("error: таблица inet fw не загружена, фаервол не работает")
        return 2
    result = last_result()
    if result == "error":
        print("error: последнее обновление списков закончилось ошибкой, см. журнал ошибок")
        return 2
    if result == "warn":
        print("warn: последнее обновление списков прошло с предупреждениями")
        return 1
    if not quiet("systemctl", "is-active", "--quiet", "fw-update.timer"):
        print("warn: таймер обновления fw-update.timer не запущен")
        return 1
    if result != "ok":
        print("warn: результат последнего обновления неизвестен")
        return 1
    print("ok: правила загружены, последнее обновление без ошибок")
    return 0


def ask_yes_within(prompt, again, timeout):
    import select
    import time
    # Читаем напрямую из дескриптора: если ввод пришёл пачкой (вставка, лишний Enter), буфер Python не прячет оставшиеся строки от select.
    fd = sys.stdin.fileno()
    pending = b""
    try:
        import termios
        termios.tcflush(fd, termios.TCIFLUSH)  # «да», набранное до вопроса, не должно подтвердить правила без проверки
    except Exception:
        pass  # не терминал (канал, файл): сбрасывать нечего
    deadline = time.monotonic() + min(timeout, 86400)  # select() не принимает огромные сроки
    print(prompt, end="", flush=True)
    while True:
        while b"\n" not in pending:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not select.select([fd], [], [], remaining)[0]:
                print()
                return False
            chunk = os.read(fd, 4096)
            if not chunk:
                print()
                return False
            pending += chunk
        line, _, pending = pending.partition(b"\n")
        raw = line.decode("utf-8", "replace").strip()
        if raw.casefold() == "да":
            return True
        if raw.casefold() in ("нет", "отмена"):
            return False
        print(explain_unclear_answer(raw, "«да», пока не вышло время; «нет» отменит"))
        print(again, end="", flush=True)


def ask_confirmation(timeout):
    return ask_yes_within(f"Правила работают? Введите «да» за {timeout} с: ", "Правила работают? Введите «да»: ", timeout)


WIDE_PENDING = DIRECTORY / "wide-pending.txt"
WIDE_OK = DIRECTORY / "wide-ok.txt"


def read_wide_networks(path, with_source=False):
    result = []
    try:
        lines = path.read_text(encoding="utf-8-sig", errors="replace").splitlines()
    except OSError:
        return result
    for line in lines:
        source, tab, value = line.partition("\t")
        if not tab:
            source, value = "", line
        value = value.partition("#")[0].strip()
        try:
            network = ipaddress.ip_network(value)
        except ValueError:
            continue
        result.append((source, network) if with_source else network)
    return result


def ask_wide_networks():
    """Сети, которые шире порога, скрипт пропускает. Здесь их можно подтвердить. True — список изменился."""
    approved_pairs = {(source, network) for source, network in read_wide_networks(WIDE_OK, True) if source}
    approved_any = {network for source, network in read_wide_networks(WIDE_OK, True) if not source}
    pending = {(source, network) for source, network in read_wide_networks(WIDE_PENDING, True)
               if network not in approved_any and (source, network) not in approved_pairs}
    hopeless = sorted(pending, key=lambda item: (item[0], str(item[1])))
    hopeless = [item for item in hopeless if item[1].prefixlen <= 1]
    if hopeless:
        paint(31, "Сети /0 и /1 не подтверждаются: они закрыли бы почти весь интернет. Убери их из источника:")
        for source, network in hopeless:
            print(f"  {network_text(network)} — источник {source or 'не указан'}")
    items = sorted({item for item in pending if item[1].prefixlen > 1},
                   key=lambda item: (-item[1].num_addresses, item[0], str(item[1])))
    # Уже подтверждённые сети плюс предлагаемые не должны закрывать всё семейство адресов.
    accepted = [network for source, network in read_wide_networks(WIDE_OK, True) if network.prefixlen > 1]
    offered, refused = [], []
    for source, network in sorted(items, key=lambda item: (-item[1].prefixlen, item[0], str(item[1]))):
        holes = [ipaddress.ip_network(item) for item in ("0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "::/128", "::1/128", "fe80::/10", "ff00::/8")]
        holes = [item for item in holes + list(PRIVATE_NETS) if item.version == network.version]
        trial = [item for item in accepted if item.version == network.version] + [network] + holes
        if any(item.prefixlen == 0 for item in ipaddress.collapse_addresses(trial)):
            refused.append((source, network))
        else:
            accepted.append(network)
            offered.append((source, network))
    if refused:
        paint(31, "Эти сети подтвердить нельзя: вместе с уже подтверждёнными они закрыли бы весь интернет, блокировка потеряла бы смысл:")
        for source, network in refused:
            print(f"  {network_text(network)} — источник {source or 'не указан'}")
    items = sorted(offered, key=lambda item: (-item[1].num_addresses, item[0], str(item[1])))
    if not items:
        return False
    print()
    paint(33, f"Найдены слишком широкие сети: {len(items)}. Сейчас они пропускаются и не блокируются.")
    print("Если это ошибка источника, оставь как есть. Если сеть нужна — подтверди.")
    for source, network in items[:30]:
        total = f"{network.num_addresses:,}".replace(",", " ")
        print(f"  {network_text(network)} — {total} адресов — источник {source or 'не указан'}")
    if len(items) > 30:
        print(f"  … и ещё {len(items) - 30} (они не подтверждаются этим ответом)")
    answer = input("Блокировать эти сети? Введи «да», Enter — не блокировать: ").strip().casefold()
    if answer != "да":
        print("Сети остаются неблокируемыми. Спросим снова при следующей проверке.")
        return False
    append_entries(WIDE_OK, [(f"{source}\t" if source else "") + f"{network_text(network)}  # подтверждено {datetime.date.today()}"
                             for source, network in items[:30]])
    print("Сохранено в wide-ok.txt. Эти сети теперь блокируются при каждом обновлении.")
    if len(items) > 30:
        print(f"Остальные сети ({len(items) - 30}) не подтверждены: спросим при следующей проверке.")
    return True


PRIVATE_PENDING = DIRECTORY / "private-pending.txt"
PRIVATE_OK = DIRECTORY / "private-ok.txt"
PRIVATE_NETS = [ipaddress.ip_network(item) for item in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7")]
PRIVATE_SOURCE_RE = re.compile(r"[A-Za-z0-9._@:/+~-]{1,200}")


def ask_private_networks():
    """Частные сети из списков скрипт не блокирует. Здесь их можно разрешить. True — список изменился."""
    allowed = read_wide_networks(PRIVATE_OK, True)
    pairs = {(source, network) for source, network in allowed if source}
    anynet = {network for source, network in allowed if not source}
    items = sorted({(source, network) for source, network in read_wide_networks(PRIVATE_PENDING, True)
                    if network not in anynet and (source, network) not in pairs and PRIVATE_SOURCE_RE.fullmatch(source or "")},
                   key=lambda item: (item[0], str(item[1])))
    if not items:
        return False
    print()
    paint(33, f"В списках найдены частные сети: {len(items)}. Сейчас они пропускаются и не блокируются.")
    for source, network in items[:30]:
        print(f"  {network_text(network)} — источник {source}")
    if len(items) > 30:
        print(f"  … и ещё {len(items) - 30} (они не разрешаются этим ответом)")
    print("Если это ошибка источника, оставь как есть. Если сеть нужна — разреши.")
    answer = input("Блокировать эти частные сети? Введи «да», Enter — не блокировать: ").strip().casefold()
    if answer != "да":
        print("Частные сети остаются неблокируемыми. Спросим снова при следующей проверке.")
        return False
    append_entries(PRIVATE_OK, [f"{source}\t{network_text(network)}  # разрешено {datetime.date.today()}" for source, network in items[:30]])
    print("Сохранено в private-ok.txt. Эти сети теперь блокируются при каждом обновлении.")
    return True


def allow_private(value, source):
    """fw-menu --allow-private СЕТЬ ИСТОЧНИК: разрешает блокировать частную сеть из этого источника."""
    try:
        network = ipaddress.ip_network(value, strict=False)
    except ValueError:
        print(f"Не похоже на сеть: {clean_text(value[:60])}", file=sys.stderr)
        raise SystemExit(2)
    if network.version == 6 and network.subnet_of(ipaddress.ip_network("::ffff:0:0/96")):
        network = ipaddress.ip_network((ipaddress.IPv4Address(int(network.network_address) & 0xFFFFFFFF), network.prefixlen - 96))
    if not any(network.version == item.version and network.subnet_of(item) for item in PRIVATE_NETS):
        print(f"{network_text(network)} — не частная сеть, разрешать её не нужно.", file=sys.stderr)
        raise SystemExit(2)
    if not PRIVATE_SOURCE_RE.fullmatch(source):
        print("Источник: имя списка из сообщения (буквы, цифры и . _ @ : / + ~ -).", file=sys.stderr)
        raise SystemExit(2)
    if any(item_source == source and item == network for item_source, item in read_wide_networks(PRIVATE_OK, True)):
        print(f"{network_text(network)} из {source} уже разрешена.")
        return
    append_entries(PRIVATE_OK, [f"{source}\t{network_text(network)}  # разрешено {datetime.date.today()}"])
    print(f"Разрешено: {network_text(network)} из {source}. Применится при следующем обновлении: {UPDATER}")


def dry_run():
    ok = run(UPDATER, "--dry")
    changed = ask_wide_networks()
    changed = ask_private_networks() or changed
    if changed:
        print("Повторяю проверку с учётом подтверждённых сетей.")
        ok = run(UPDATER, "--dry")
    return ok


def read_lines(path):
    try:
        return path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []


def certbot_renewals():
    """Сертификаты certbot: имя и параметры продления из renewal/*.conf (только чтение)."""
    result = []
    for conf in sorted(Path("/etc/letsencrypt/renewal").glob("*.conf")):
        values = {}
        for line in read_lines(conf):
            key, separator, value = line.partition("=")
            if separator and key.strip() in ("authenticator", "pre_hook", "post_hook", "renew_hook", "deploy_hook"):
                values[key.strip()] = value.strip()
        result.append((conf.stem, values))
    return result


def acme_sh_present():
    return Path("/root/.acme.sh").is_dir()


def acme_sh_modes():
    """Как acme.sh проверяет домены: [(домен, режим)] по Le_Webroot в его настройках. Режим: dns, standalone, webroot или None."""
    result = []
    for conf in sorted(Path("/root/.acme.sh").glob("*/*.conf")):
        if conf.parent.name != conf.stem and conf.parent.name != conf.stem + "_ecc":
            continue
        for line in read_lines(conf):
            key, separator, value = line.partition("=")
            if separator and key.strip() == "Le_Webroot":
                value = value.strip().strip("'\"")
                mode = "dns" if value.startswith("dns") else "standalone" if value == "no" else "webroot" if value.startswith("/") else None
                result.append((conf.stem, mode))
    return result


def renewal_hook_files():
    base = Path("/etc/letsencrypt/renewal-hooks")
    found = {}
    for kind in ("pre", "post", "deploy"):
        folder = base / kind
        if folder.is_dir():
            files = [item.name for item in sorted(folder.iterdir()) if item.is_file() and os.access(item, os.X_OK)]
            if files:
                found[kind] = files
    return found


def renewal_cron_lines():
    """Задания cron, связанные с продлением сертификатов: [(где, строка)]."""
    sources = [("/etc/crontab", read_lines(Path("/etc/crontab")))]
    for path in sorted(Path("/etc/cron.d").glob("*")):
        if path.is_file():
            sources.append((str(path), read_lines(path)))
    sources.append(("crontab root", probe_output("crontab", "-l").splitlines()))
    found = []
    for place, lines in sources:
        for line in lines:
            text = line.strip()
            if text and not text.startswith("#") and re.search(r"certbot|acme\.sh|letsencrypt", text):
                found.append((place, text))
    return found


def port80_report(policy, listeners):
    """Строки о порте 80 и о том, чем он открывается на время продления. Не гадает: если не уверен, так и пишет."""
    lines = []
    listening = any(proto == "tcp" and port == 80 and not loopback for proto, port, _, loopback in listeners)
    exposed, _ = exposure(policy, "tcp", 80)
    if not listening:
        lines.append("Порт 80: никто не слушает")
    elif exposed == "closed":
        lines.append("Порт 80: слушает, снаружи закрыт ufw")
    elif exposed == "limited":
        lines.append("Порт 80: слушает, ufw пускает только часть адресов")
    else:
        lines.append("Порт 80: открыт" + ("" if policy is not None else " (ufw не активен)"))
    certificates = certbot_renewals()
    hooks = renewal_hook_files()
    cron = renewal_cron_lines()
    acme_sh = acme_sh_present()
    if not certificates and not cron and not acme_sh:
        lines.append("Продление сертификатов: certbot и acme.sh не найдены. Так бывает, если сертификаты самоподписанные, "
                     "выданы Cloudflare Origin или получены другим способом: им порт 80 для продления не нужен")
        return lines
    need_http = False
    for name, values in certificates:
        authenticator = values.get("authenticator", "не указан")
        if "dns" in authenticator:
            lines.append(f"Сертификат {name}: проверка через DNS ({authenticator}), порт 80 для продления не нужен")
        else:
            need_http = need_http or authenticator in ("nginx", "webroot", "standalone", "apache", "не указан")
            lines.append(f"Сертификат {name}: проверка через {authenticator}, нужен порт 80")
    if acme_sh:
        modes = acme_sh_modes()
        for name, mode in modes:
            if mode == "dns":
                lines.append(f"acme.sh {name}: проверка через DNS, порт 80 для продления не нужен")
            elif mode in ("standalone", "webroot"):
                need_http = True
                lines.append(f"acme.sh {name}: проверка через {mode}, нужен порт 80")
        if not modes or any(mode is None for _, mode in modes):
            lines.append("Найден acme.sh (/root/.acme.sh): как он проверяет часть доменов, не определяется")
    handled = False
    for kind, files in hooks.items():
        lines.append(f"Хуки certbot ({kind}): {', '.join(files)}")
        handled = handled or kind in ("pre", "post")
    for name, values in certificates:
        for key in ("pre_hook", "post_hook"):
            if values.get(key):
                lines.append(f"Хук в настройках {name}: {key} = {values[key]}")
                handled = True
    for place, text in cron:
        if re.search(r"ufw|iptables|nft|:80|\b80\b", text):
            lines.append(f"Задание cron ({place}) трогает файрвол или порт 80: {text[:140]}")
            handled = True
    if need_http and listening and exposed == "closed" and not handled:
        lines.append("ВНИМАНИЕ: порт закрыт, а способа открыть его на время продления не найдено — продление может не сработать")
    elif need_http and listening and exposed == "open" and handled:
        lines.append("Порт 80 открыт постоянно, хотя есть хук или задание, которые его открывают: проверь, что после продления он закрывается")
    elif need_http and listening and exposed == "open" and not handled:
        lines.append("Порт 80 открыт постоянно, поэтому открывать его на время продления не нужно. "
                     "Хотите закрывать его между продлениями: настройте хуки certbot pre и post (открыть и закрыть порт в ufw)")
    elif need_http and not handled:
        lines.append("Открытие и закрытие порта 80 вокруг продления не найдено — если оно настроено иначе (скриптом, контейнером), здесь этого не видно")
    return lines


def ssh_ports():
    ports = sorted({int(value) for line in probe_output("sshd", "-T").splitlines()
                    for key, _, value in [line.partition(" ")] if key.casefold() == "port" and value.isdigit()})
    if ports:
        return ports
    import glob
    found, seen = set(), set()

    def scan(path, depth=0):
        if depth > 4 or str(path) in seen:
            return
        seen.add(str(path))
        for line in read_lines(Path(path)):
            match = re.match(r"\s*port\s+(\d+)\s*(?:#.*)?$", line, re.I)
            if match:
                found.add(int(match[1]))
            include = re.match(r"\s*include\s+(.+)", line, re.I)
            if include:
                for pattern in include[1].split():
                    for name in sorted(glob.glob(pattern if pattern.startswith("/") else "/etc/ssh/" + pattern)):
                        scan(name, depth + 1)
    scan("/etc/ssh/sshd_config")
    return sorted(found) or [22]


NFT_TABLE_NOTES = {
    "inet fw": "наша",
    "ip remnanode": "плагины ноды Remnawave (Torrent Blocker и др.)",
    "ip6 remnanode6": "плагины ноды Remnawave (Torrent Blocker и др.)",
    "inet geoblock": "старый геофильтр, его заменяет inet fw",
    "ip filter": "чужая, ведётся iptables-nft (обычно ufw или Docker), мы её не трогаем",
    "ip6 filter": "чужая, ведётся iptables-nft (обычно ufw или Docker), мы её не трогаем",
    "ip nat": "чужая, ведётся iptables-nft (обычно Docker), мы её не трогаем",
    "ip6 nat": "чужая, ведётся iptables-nft (обычно Docker), мы её не трогаем",
    "inet vps_warp": "чужая, Cloudflare WARP (подрезка MSS и метки пакетов), мы её не трогаем",
}


def show_server_overview():
    print("\nЧто ещё есть на сервере (только чтение, ничего не меняется)")
    tables = [line.strip()[len("table "):] for line in probe_output("nft", "list", "tables").splitlines()
              if line.strip().startswith("table ")]
    print("Таблицы nftables:" if tables else "Таблицы nftables: не найдены")
    for table in tables:
        note = NFT_TABLE_NOTES.get(table)
        print(f"  {table}" + (f" — {note}" if note else " — чужая (Docker, ufw и т. д.), мы её не трогаем"))
    ufw_text = ""
    try:
        ufw_text = subprocess.run(["ufw", "status", "verbose"], text=True, capture_output=True, timeout=8,
                                  check=False, env={**os.environ, "LC_ALL": "C"}).stdout
    except (OSError, subprocess.TimeoutExpired):
        pass
    policy = ufw_policy(ufw_text)
    if policy is None:
        prepared = [line.strip() for line in probe_output("ufw", "show", "added").splitlines()
                    if line.strip().startswith("ufw ")]
        print("ufw: не активен или не установлен" + (f"; заготовлены правила (не действуют): "
              f"{'; '.join(item[4:] for item in prepared)}" if prepared else ""))
    else:
        print("ufw: активен, входящие " + ("разрешены" if policy["allow"] else "закрыты кроме правил"))
    listeners = parse_listeners(probe_output("ss", "-H", "-lntup"))
    outside = sorted((port, proto, name) for proto, port, name, loopback in listeners if not loopback)
    print("Слушают не только локально:" if outside else "Снаружи ничего не слушает")
    names_by_port = {}
    for port, proto, name in outside:
        names_by_port.setdefault((port, proto), []).append(name)
    merged = []
    for (port, proto), names in sorted(names_by_port.items()):
        real = [name for name in names if name and name != "systemd"]
        if real and "systemd" in names:
            # Один и тот же порт слушают служба и сокет-активация systemd: показываем одной строкой.
            merged.append((port, proto, ", ".join(dict.fromkeys(real)) + " (через сокет systemd)"))
        else:
            merged.extend((port, proto, name) for name in dict.fromkeys(names))
    for port, proto, name in merged:
        state, sources = exposure(policy, proto, port)
        label = {"open": "открыт", "closed": "закрыт ufw", "limited": "ufw пускает только " + ", ".join(sources)}[state]
        print(f"  {proto.upper()} {port} — {name or 'процесс не определён'}, {label}")
    for port in ssh_ports():
        state, _ = exposure(policy, "tcp", port)
        suffix = {"open": "открыт", "closed": "в ufw закрыт — при включённом ufw доступ по SSH пропадёт",
                  "limited": "ограничен адресами"}[state]
        print(f"SSH: порт {port} — {suffix}")
    width = max(60, min(shutil.get_terminal_size((100, 24)).columns - 2, 110))
    for line in port80_report(policy, listeners):
        print(textwrap.fill(line, width=width, subsequent_indent="  ", break_long_words=False, break_on_hyphens=False))


def offer_apply():
    try:
        apply_rules()
    except EOFError:
        print()
        print("Применить позже: fw-menu → 4 → 2.")


SSH_KEYS_FILE = DIRECTORY / "ssh-keys.json"
SSH_KEY_TTL = 24 * 3600
SSH_SWEEP_UNIT = "fw-ssh-key-sweep"


def log_menu_error(message):
    # Строка в журнал ошибок: управляющие символы убираем (имя файла может прийти от пользователя).
    import time
    text = re.sub(r"[\x00-\x1f\x7f]", " ", str(message))[:300]
    old = os.umask(0o077)
    try:
        with ERROR_LOG.open("a", encoding="utf-8", errors="replace") as handle:
            handle.write(f"{time.strftime('%F %T')} menu ERR: {text}\n")
    except OSError:
        pass
    finally:
        os.umask(old)


def safe_sweep():
    # Зачистка при запуске меню и по таймеру не должна ронять запуск.
    try:
        sweep_ssh_keys()
    except Exception as error:
        log_menu_error(f"зачистка SSH-ключей: {type(error).__name__}: {error}")


@contextlib.contextmanager
def ssh_keys_locked():
    with (DIRECTORY / ".sshkey.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def clean_ssh_item(entry):
    # Файл пишет root, но его могли испортить вручную: поля с неверным типом заменяем безопасными значениями.
    item = dict(entry)
    for key in ("id", "file", "pub", "fingerprint", "comment", "state"):
        if not isinstance(item.get(key), str):
            item[key] = ""
    if not isinstance(item.get("user"), str) or not item["user"]:
        item["user"] = "root"
    for key in ("comment", "fingerprint"):
        item[key] = clean_text(item[key])  # только для показа: escape-последовательности из файла экран не очищают
    import math
    for key in ("created", "used"):
        if isinstance(item.get(key), bool) or not isinstance(item.get(key), (int, float)) or not math.isfinite(item[key]):
            item.pop(key, None)
    return item


def load_ssh_keys():
    try:
        data = json.loads(SSH_KEYS_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError):
        return []
    return [clean_ssh_item(item) for item in data if isinstance(item, dict)] if isinstance(data, list) else []


def save_ssh_keys(items):
    write_text_atomic(SSH_KEYS_FILE, json.dumps(items, ensure_ascii=False, indent=1) + "\n")


def ssh_key_user():
    # Для кого создаётся ключ: пользователь, под которым ты вошёл (при sudo — тот, кто его вызвал), иначе root.
    import pwd
    names = [os.environ.get("SUDO_USER", "")]
    who = probe_output("who", "-m").split()
    names.append(who[0] if who else "")
    names.append(probe_output("logname").strip())
    for name in names:
        if name:
            try:
                pwd.getpwnam(name)
            except KeyError:
                continue
            return name
    return "root"


def unmap_address(text):
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return text
    return str(getattr(address, "ipv4_mapped", None) or address)


def ssh_session_sockets():
    # ((адрес_сервера, порт_сервера), (адрес_клиента, порт_клиента)) текущего SSH-подключения; None — определить не удалось.
    def split(value):
        host, _, port = value.rpartition(":")
        return unmap_address(host.strip("[]").partition("%")[0]), int(port) if port.isdigit() else 0

    parts = os.environ.get("SSH_CONNECTION", "").split()
    if len(parts) == 4 and parts[1].isdigit() and parts[3].isdigit():
        return (parts[2], int(parts[3])), (parts[0], int(parts[1]))
    pids, pid = set(), os.getppid()
    for _ in range(32):
        if pid <= 1 or pid in pids:
            break
        pids.add(pid)
        try:
            pid = int(Path(f"/proc/{pid}/stat").read_text().split(") ", 1)[1].split()[1])
        except (OSError, ValueError, IndexError):
            break
    for line in probe_output("ss", "-Htnp", "state", "established").splitlines():
        fields = line.split()
        if len(fields) > 4 and "sshd" in line and any(f"pid={item}," in line for item in pids):
            return split(fields[-3]), split(fields[-2])
    return None


def ssh_session_endpoint():
    # (адрес, порт), к которым ты подключился по SSH. Адрес "" — не определён или не публичный (тогда его вводит человек).
    sockets = ssh_session_sockets()
    if not sockets:
        return "", 0
    (host, port), _ = sockets
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return "", port
    if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_unspecified:
        return "", port
    return str(ip), port


def authorized_keys_path(user):
    import pwd
    home = pwd.getpwnam(user).pw_dir
    spec = ".ssh/authorized_keys"
    for line in probe_output("sshd", "-T").splitlines():
        key, _, value = line.partition(" ")
        if key.casefold() == "authorizedkeysfile" and value.split():
            spec = value.split()[0]
            break
    if spec.casefold() == "none":
        raise ValueError("в sshd_config стоит AuthorizedKeysFile none: sshd не читает файл ключей, ключ добавить нельзя")
    uid = str(pwd.getpwnam(user).pw_uid)
    path = re.sub(r"%([huU%])", lambda match: {"h": home, "u": user, "U": uid, "%": "%"}[match[1]], spec)
    return Path(path if path.startswith("/") else os.path.join(home, path))


def pubkey_auth_enabled():
    for line in probe_output("sshd", "-T").splitlines():
        key, _, value = line.partition(" ")
        if key.casefold() == "pubkeyauthentication":
            return value.strip().casefold() == "yes"
    return True


AUTHORIZED_KEY_LINE = re.compile(r'^\s*(?:(?:[^\s"]|"(?:[^"\\]|\\.)*")+\s+)?(?:ssh|ecdsa|sk)-\S+\s+([A-Za-z0-9+/]+=*)(?:\s|$)')


def public_key_blob(line):
    if line.lstrip().startswith("#"):
        return ""
    match = AUTHORIZED_KEY_LINE.match(line)
    return match.group(1) if match else ""


def ssh_fingerprint(public_line):
    import base64
    import hashlib
    try:
        blob = base64.b64decode(public_key_blob(public_line) + "==")
    except ValueError:
        return ""
    return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")


def generate_ssh_key(path, comment, with_passphrase):
    if not shutil.which("ssh-keygen"):
        raise ValueError("не найден ssh-keygen. Установи пакет openssh-client")
    command = ["ssh-keygen", "-q", "-t", "ed25519", "-C", comment, "-f", str(path)]
    if not with_passphrase:
        command += ["-N", ""]
    if subprocess.run(command, check=False).returncode or not path.exists():
        raise ValueError("ssh-keygen не создал ключ")


@contextlib.contextmanager
def as_user(user):
    """Работа с файлами от имени пользователя (для root: временно понижаем права)."""
    import pwd
    entry = pwd.getpwnam(user)
    if os.geteuid() != 0 or entry.pw_uid == 0:
        yield entry
        return
    groups, egid = os.getgroups(), os.getegid()
    os.initgroups(user, entry.pw_gid)
    os.setegid(entry.pw_gid)
    os.seteuid(entry.pw_uid)
    try:
        yield entry
    finally:
        os.seteuid(0)
        os.setegid(egid)
        os.setgroups(groups)


def under_home(path, entry):
    home = entry.pw_dir.rstrip("/")
    return bool(home) and str(path).startswith(home + "/")


def user_files(user, path):
    """Контекст для файла: в домашнем каталоге с правами пользователя, вне него (например, /etc/ssh/authorized_keys) как есть."""
    import pwd
    return as_user(user) if under_home(path, pwd.getpwnam(user)) else contextlib.nullcontext()


SSH_FILE_LIMIT = 1024 * 1024


def read_key_file(descriptor, path):
    """Читает уже открытый файл целиком: только обычный файл и не больше SSH_FILE_LIMIT (FIFO и /dev/zero отвергаются)."""
    if not stat.S_ISREG(os.fstat(descriptor).st_mode):
        raise PermissionError(f"{path}: это не обычный файл, ключ не изменён")
    chunks, total = [], 0
    while True:
        chunk = os.read(descriptor, 65536)
        if not chunk:
            return b"".join(chunks)
        total += len(chunk)
        if total > SSH_FILE_LIMIT:
            raise PermissionError(f"{path}: файл больше 1 МиБ, ключ не изменён")
        chunks.append(chunk)


def add_authorized_key(user, public_line):
    import errno
    import pwd
    path = authorized_keys_path(user)
    entry = pwd.getpwnam(user)
    blob = public_key_blob(public_line)
    inside = under_home(path, entry)
    nofollow = 0 if inside else os.O_NOFOLLOW
    with (as_user(user) if inside else contextlib.nullcontext()):
        if not path.parent.exists():
            # Вне дома каталог остаётся у root: отданный пользователю, он позволил бы подложить ссылку на чужой файл.
            path.parent.mkdir(mode=0o700 if inside else 0o755, parents=True)
        created = False
        try:
            descriptor = os.open(path, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_APPEND | os.O_NOFOLLOW,
                                 0o600 if inside else 0o644)
            created = True
        except FileExistsError:
            try:
                descriptor = os.open(path, os.O_RDWR | os.O_APPEND | os.O_NONBLOCK | nofollow)
            except OSError as error:
                if error.errno == errno.ELOOP:
                    raise PermissionError(f"{path} подменён ссылкой, ключ не добавлен") from None
                raise
        try:
            if created:
                os.fchmod(descriptor, 0o600 if inside else 0o644)  # sshd читает файл от имени пользователя
            current = read_key_file(descriptor, path).decode("utf-8", "replace")
            if any(public_key_blob(line) == blob for line in current.splitlines()):
                return path
            addition = ("\n" if current and not current.endswith("\n") else "") + public_line.strip() + "\n"
            os.write(descriptor, addition.encode("utf-8"))
        finally:
            os.close(descriptor)
    return path


def remove_authorized_key(user, public_line):
    import errno
    import pwd
    try:
        path = authorized_keys_path(user)
        entry = pwd.getpwnam(user)
    except (OSError, KeyError, ValueError):
        return
    inside = under_home(path, entry)
    with (as_user(user) if inside else contextlib.nullcontext()):
        try:
            descriptor = os.open(path, os.O_RDWR | os.O_NONBLOCK | (0 if inside else os.O_NOFOLLOW))
        except OSError as error:
            if error.errno == errno.ELOOP:
                raise PermissionError(f"{path} подменён ссылкой, файл не изменён") from None
            if error.errno in (errno.ENOENT, errno.ENOTDIR):
                return
            raise
        try:
            blob = public_key_blob(public_line)
            if not blob:
                return  # нет отпечатка: искать нечего, иначе совпали бы любые строки без ключа
            lines = read_key_file(descriptor, path).splitlines(keepends=True)
            kept = [line for line in lines if public_key_blob(line.decode("utf-8", "replace")) != blob]
            if len(kept) != len(lines):
                os.lseek(descriptor, 0, os.SEEK_SET)  # на месте и по тому же дескриптору: владелец и права не меняются
                os.ftruncate(descriptor, 0)
                os.write(descriptor, b"".join(kept))
        finally:
            os.close(descriptor)


def unlink_key_file(path):
    try:
        path.unlink(missing_ok=True)
    except PermissionError:
        if path.parent.name != ".fw-key":
            raise
        os.chmod(path.parent, 0o700)  # каталог закрыл сам пользователь: открываем обратно, чтобы убрать ключ
        path.unlink(missing_ok=True)


def wipe_ssh_private(item):
    import errno
    import pwd
    path = Path(item.get("file", ""))
    try:
        context = user_files(item.get("user", "root"), path)
        home_entry = pwd.getpwnam(item.get("user", "root"))
    except KeyError:
        return  # пользователя уже нет, домашний каталог не наш
    if path.parent != Path(home_entry.pw_dir) / ".fw-key" or not path.name.startswith("fw-key-"):
        return  # запись не про ключ fw-menu (повреждённый ssh-keys.json): чужие файлы не затираем
    with context:
        try:
            descriptor = os.open(path, os.O_WRONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except FileNotFoundError:
            descriptor = None
        except OSError as error:
            descriptor = None
            if error.errno != errno.EISDIR:
                unlink_key_file(path)  # подложенная ссылка или недоступный файл: убираем сам путь, а не то, куда он ведёт
        if descriptor is not None:
            regular = False
            try:
                info = os.fstat(descriptor)
                regular = stat.S_ISREG(info.st_mode)
                if regular and info.st_nlink == 1 and info.st_size <= SSH_FILE_LIMIT:  # жёсткая ссылка на чужой файл не затирается  # настоящий ключ — килобайты; огромный файл не затираем целиком
                    os.write(descriptor, os.urandom(info.st_size))
                    os.fsync(descriptor)
            except OSError:
                pass
            finally:
                os.close(descriptor)
            if regular:
                unlink_key_file(path)
        with contextlib.suppress(OSError):
            path.parent.rmdir()


def ssh_login_log(since):
    try:
        result = subprocess.run(["journalctl", "--no-pager", "-o", "cat", "--since", f"@{int(since)}",
                                 "-t", "sshd", "-t", "sshd-session", "-t", "ssh", "_UID=0"],
                                capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=15, check=False)
    except (OSError, subprocess.SubprocessError):
        result = None
    if result is not None and result.returncode == 0:
        return result.stdout
    for name in ("/var/log/auth.log", "/var/log/secure"):
        try:
            return Path(name).read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
    return ""


def ssh_key_used(fingerprint, since):
    if not fingerprint:  # пустая строка «входит» в любую строку журнала и засчитала бы чужой вход
        return False
    return any("Accepted publickey" in line and fingerprint in line for line in ssh_login_log(since).splitlines())


def schedule_ssh_sweep():
    subprocess.run(["systemd-run", "--quiet", "--collect", "--unit=" + SSH_SWEEP_UNIT, "--on-active=2min",
                    "--on-unit-active=2min", str(MENU_FILE), "--ssh-key-sweep"],
                   check=False, capture_output=True)


def drop_pending_ssh_keys():
    # После удаления скрипта зачистка по таймеру уже не сработает: неиспользованные ключи убираем сразу.
    with contextlib.suppress(Exception):
        sweep_ssh_keys()  # ключ, которым уже вошли, получает «used», и его строку в authorized_keys не трогаем
    for item in load_ssh_keys():
        if item.get("state") == "pending":
            with contextlib.suppress(Exception):
                wipe_ssh_private(item)
            with contextlib.suppress(Exception):
                remove_authorized_key(item.get("user", "root"), item.get("pub", ""))


def sweep_ssh_keys():
    # Приватная часть удаляется после первого входа этим ключом или через сутки, если вход не состоялся.
    import time
    if not SSH_KEYS_FILE.exists():
        return
    now = time.time()
    with ssh_keys_locked():
        items, kept, changed = load_ssh_keys(), [], False
        for item in items:
            if item.get("state") == "pending":
                try:
                    if "created" not in item:  # без отметки времени срок не отсчитывается: начинаем с сегодняшнего дня
                        item["created"] = now
                        changed = True
                    if ssh_key_used(item.get("fingerprint", ""), item["created"]):
                        wipe_ssh_private(item)
                        item["state"], item["used"] = "used", now
                        item.pop("error", None)
                        changed = True
                    elif now - item["created"] > SSH_KEY_TTL:
                        wipe_ssh_private(item)
                        remove_authorized_key(item.get("user", "root"), item.get("pub", ""))
                        changed = True
                        continue
                except Exception as error:  # один сбойный ключ не должен останавливать остальных и запуск меню
                    text = f"{type(error).__name__}: {error}"
                    if item.get("error") != text:  # в журнал один раз, а не каждые две минуты
                        item["error"] = text
                        changed = True
                        log_menu_error(f"SSH-ключ {item.get('comment', '')}: {text}")
            kept.append(item)
        if changed:
            save_ssh_keys(kept)
    if not any(item.get("state") == "pending" for item in kept):
        subprocess.run(["systemctl", "stop", SSH_SWEEP_UNIT + ".timer"], check=False, capture_output=True)


def scp_hint(item):
    host, port = ssh_session_endpoint()
    if not host:
        host = "IP_ВАШЕГО_СЕРВЕРА"
    elif ":" in host:
        host = f"[{host}]"
    option = f"-P {port} " if port and port != 22 else ""
    return f"scp {option}{item['user']}@{host}:{item['file']} ."


def show_ssh_key(item):
    try:
        path = Path(item["file"])
        with user_files(item.get("user", "root"), path):
            descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            try:
                private = read_key_file(descriptor, path).decode("utf-8", "replace").strip()
            finally:
                os.close(descriptor)
    except (OSError, KeyError):
        print("Приватная часть этого ключа уже удалена с сервера (вход им выполнен или прошли сутки).")
        return
    if not re.fullmatch(r"[\x20-\x7e\n]+", private):
        print("Файл ключа повреждён (в нём не только текст ключа), показывать его не буду.")
        return
    host, _ = ssh_session_endpoint()
    print_box("SSH-ключ создан", "\n".join([
        "Сохраните ключ на своём устройстве. Он нужен только вам.",
        f"Пользователь: {item['user']}",
        f"Отпечаток: {item['fingerprint']}",
        f"Название: {item['comment']}"]))
    print("\nСпособ 1 (надёжнее). Скопировать файлом")
    print("  Выполните на своём компьютере (не на сервере):")
    print("    " + scp_hint(item))
    if not host:
        print("  IP_ВАШЕГО_СЕРВЕРА замените на публичный адрес сервера (он есть в панели хостера).")
    print(f"  В Termius: откройте хост → SFTP → папка {Path(item['file']).parent} → скачайте файл {Path(item['file']).name}.")
    print("\nСпособ 2. Скопировать текстом")
    print("  Копируйте всё, что между линиями, включая строки BEGIN и END:")
    print("  " + "═" * 58)
    print(private)
    print("  " + "═" * 58)
    print("  Termius: Keychain → Новый ключ → вставить → сохранить.")
    print("  Компьютер: сохраните в файл с названием ключа (подойдёт Блокнот), на Linux и macOS выдайте права: chmod 600 файл.")
    print("\nПроверка: подключитесь этим ключом. Как только вход пройдёт,")
    print("скрипт сам удалит приватную часть с сервера. Если вход не состоится,")
    print("ключ останется здесь ещё сутки, его можно показать снова.")
    print("Вход по паролю остаётся как был: ключ добавляет ещё один способ входа.")


def create_ssh_key():
    import datetime as dt
    import pwd
    import time
    if not pubkey_auth_enabled():
        paint(33, "Внимание: в sshd выключен вход по ключам (PubkeyAuthentication no). Ключ создастся, но войти им не получится, пока это не изменить.")
    default = ssh_key_user()
    user = input(f"Для какого пользователя создать ключ? Enter — {default}: ").strip() or default
    try:
        entry = pwd.getpwnam(user)
    except KeyError:
        print(f"Пользователя «{user}» на сервере нет.")
        return
    print("Ключ можно защитить парольной фразой: тогда украденный файл без неё бесполезен, но фразу придётся вводить при каждом входе.")
    with_passphrase = input("Защитить ключ парольной фразой? Введи «да» (Enter — без фразы): ").strip().casefold() == "да"
    now = dt.datetime.now()
    directory = Path(entry.pw_dir) / ".fw-key"
    stamp = now.strftime("%Y%m%d-%H%M")
    comment = "fw-menu " + now.strftime("%Y-%m-%d")
    # Ключ рождается в закрытом каталоге root, а в домашний каталог пишется с правами самого пользователя:
    # подложенная им ссылка не даст root записать или передать во владение чужой файл.
    with tempfile.TemporaryDirectory(prefix=".fw-key-", dir=DIRECTORY) as scratch:
        generated = Path(scratch) / "key"
        generate_ssh_key(generated, comment, with_passphrase)
        private_bytes = generated.read_bytes()
        public_line = Path(str(generated) + ".pub").read_text(encoding="utf-8").strip()
    add_authorized_key(user, public_line)
    path = None
    try:
        with as_user(user):
            directory.mkdir(mode=0o700, exist_ok=True)
            number = 1
            while True:
                path = directory / (f"fw-key-{stamp}.pem" if number == 1 else f"fw-key-{stamp}-{number}.pem")
                try:
                    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
                    break
                except FileExistsError:
                    number += 1
            with os.fdopen(descriptor, "wb") as handle:
                handle.write(private_bytes)
            os.chmod(path, 0o600)
        item = {"id": stamp if number == 1 else f"{stamp}-{number}", "user": user, "file": str(path), "pub": public_line,
                "fingerprint": ssh_fingerprint(public_line), "comment": comment, "created": time.time(), "state": "pending"}
        with ssh_keys_locked():
            save_ssh_keys(load_ssh_keys() + [item])
    except BaseException:
        if path is not None:
            with contextlib.suppress(Exception):
                wipe_ssh_private({"user": user, "file": str(path)})
        with contextlib.suppress(Exception):
            remove_authorized_key(user, public_line)
        raise
    schedule_ssh_sweep()
    show_ssh_key(item)


def pending_ssh_keys():
    sweep_ssh_keys()
    return [item for item in load_ssh_keys() if item.get("state") == "pending" and Path(item.get("file", "")).is_file()]


def show_ssh_key_again():
    items = pending_ssh_keys()
    if not items:
        print("Нет ключей, которые ещё ждут первого входа. Либо ключей нет, либо вход ими уже был (приватная часть удалена).")
        return
    item = items[0]
    if len(items) > 1:
        for number, entry in enumerate(items, 1):
            print(f"  {number}. {entry['comment']}, пользователь {entry['user']}")
        answer = input("Номер ключа (Enter — отмена): ").strip()
        if not answer.isdigit() or not 1 <= int(answer) <= len(items):
            return
        item = items[int(answer) - 1]
    show_ssh_key(item)


def ssh_key_state_text(item):
    import time
    if item.get("state") == "used":
        return "используется, вход этим ключом был"
    left = max(0, int(item.get("created", 0) + SSH_KEY_TTL - time.time()))
    return f"ждёт первого входа, приватная часть на сервере ещё {left // 3600} ч {left % 3600 // 60} мин"


def show_ssh_keys():
    sweep_ssh_keys()
    print("Вход по паролю: " + ("включён" if password_login_open() else "выключен, вход только по ключам"))
    show_ssh_logins()
    print()
    import time
    key_log = ssh_login_log(time.time() - 30 * 24 * 3600)
    clients = ssh_established_clients()
    items = load_ssh_keys()
    if not items:
        print("Ключей, созданных через fw-menu, нет.")
        return
    for number, item in enumerate(items, 1):
        print(f"{number}. {item['comment']}, пользователь {item['user']}")
        print(f"   {item['fingerprint']}")
        print(f"   {ssh_key_state_text(item)}")
        for text in key_presence_lines(item.get("fingerprint", ""), key_log, clients):
            print(f"   {text}")


def remove_ssh_key():
    sweep_ssh_keys()
    items = load_ssh_keys()
    if not items:
        print("Ключей, созданных через fw-menu, нет.")
        return
    for number, item in enumerate(items, 1):
        print(f"  {number}. {item['comment']}, пользователь {item['user']}, {item['fingerprint']}")
    answer = input("Номер ключа для удаления (Enter — отмена): ").strip()
    if not answer.isdigit() or not 1 <= int(answer) <= len(items):
        return
    item = items[int(answer) - 1]
    if not confirm_yes(f"Удалить ключ «{item['comment']}» пользователя {item['user']}? Устройство с этим ключом больше не войдёт. Введи «да»: "):
        print("Отменено.")
        return
    with ssh_keys_locked():
        current = [entry for entry in load_ssh_keys() if entry.get("fingerprint") != item["fingerprint"]]
        remove_authorized_key(item["user"], item["pub"])
        wipe_ssh_private(item)
        save_ssh_keys(current)
    print("Ключ удалён с сервера. Вход по паролю и другими ключами не затронут.")


SSH_NOPASS_FILE = Path("/etc/ssh/sshd_config.d/10-fw-menu-keys-only.conf")
SSH_NOPASS_UNIT = "fw-ssh-password-rollback"
SSH_NOPASS_WINDOW = 120
SSH_CONFIG_MAIN = Path("/etc/ssh/sshd_config")
SSH_ATTEMPT_PATTERNS = (
    re.compile(r"Invalid user (\S+) from (\S+) port (\d+)"),
    re.compile(r"Failed \S+ for (?:invalid user )?(\S+) from (\S+) port (\d+)"),
    re.compile(r"(?:Connection closed by|Connection reset by|Disconnected from) (?:invalid|authenticating) user (\S+) (\S+) port (\d+)"),
    re.compile(r"maximum authentication attempts exceeded for (?:invalid user )?(\S+) from (\S+) port (\d+)"),
)


def sshd_settings():
    result = {}
    for line in probe_output("sshd", "-T").splitlines():
        key, _, value = line.partition(" ")
        result.setdefault(key.casefold(), value.strip().casefold())
    return result


def password_login_open():
    # Вход по паролю возможен, если включён любой из двух способов: обычный пароль или ввод через PAM.
    settings = sshd_settings()
    return settings.get("passwordauthentication", "yes") != "no" or settings.get("kbdinteractiveauthentication", "yes") != "no"


def ssh_config_files():
    files = [SSH_CONFIG_MAIN]
    drop_in = SSH_CONFIG_MAIN.parent / "sshd_config.d"
    if drop_in.is_dir():
        files += sorted(drop_in.glob("*.conf"))
    return files


def ssh_config_hits(pattern):
    found = []
    for path in ssh_config_files():
        for line in read_lines(path):
            text = line.strip()
            if text and not text.startswith("#") and re.match(pattern, text, re.I):
                found.append(f"{path}: {text}")
    return found


def current_session_used_key():
    # True — это подключение прошло по ключу; False — иначе; None — подключение определить не удалось.
    import time
    sockets = ssh_session_sockets()
    if not sockets:
        return None
    _, (address, port) = sockets
    needle = f"from {address} port {port} "
    log = ssh_login_log(time.time() - 30 * 24 * 3600)
    return any("Accepted publickey" in line and needle in line for line in log.splitlines())


def reload_sshd():
    for unit in ("ssh", "sshd"):
        result = subprocess.run(["systemctl", "reload", unit], check=False, capture_output=True)
        if result.returncode == 0:
            return True
    return False


def sshd_config_valid():
    return subprocess.run(["sshd", "-t"], check=False, capture_output=True).returncode == 0


def write_nopass_file(keyword):
    SSH_NOPASS_FILE.parent.mkdir(parents=True, exist_ok=True)
    SSH_NOPASS_FILE.write_text("# Создан fw-menu: вход только по ключам. Вернуть пароль: пункт «Вернуть вход по паролю» или удалить этот файл и выполнить systemctl reload ssh.\n"
                               f"PasswordAuthentication no\n{keyword} no\n", encoding="utf-8")
    os.chmod(SSH_NOPASS_FILE, 0o644)


def stop_nopass_timer():
    subprocess.run(["systemctl", "stop", SSH_NOPASS_UNIT + ".timer"], check=False, capture_output=True)


def restore_password_login(announce=True):
    existed = SSH_NOPASS_FILE.exists()
    SSH_NOPASS_FILE.unlink(missing_ok=True)
    reloaded = True
    if existed:
        reloaded = sshd_config_valid() and reload_sshd()
    stop_nopass_timer()
    if announce:
        if not existed:
            print("Отдельной настройки fw-menu нет: вход по паролю fw-menu не менял.")
        elif reloaded:
            print("Вход по паролю возвращён.")
        else:
            print("Файл настройки удалён, но sshd перезагрузить не удалось: выполните systemctl reload ssh.")
    return reloaded


def disable_password_login():
    if not password_login_open():
        print("Вход по паролю уже выключен.")
        sockets = ssh_session_sockets()
        if sockets:
            print(f"Текущее подключение: {sockets[1][0]}, порт {sockets[1][1]}.")
        return
    used = current_session_used_key()
    if used is None:
        print(textwrap.fill("Не удалось определить текущее SSH-подключение (возможно, вы в консоли хостера). "
                            "Зайдите на сервер по SSH по ключу и повторите.", width=92))
        return
    sockets = ssh_session_sockets()
    client = f"{sockets[1][0]}, порт {sockets[1][1]}" if sockets else ""
    if not used:
        print(f"Текущее подключение: {client}, вход был не по ключу.")
        print(textwrap.fill("Это подключение прошло не по ключу. Если отключить пароль сейчас, вход потеряется, "
                            "если ключ не работает. Зайдите на сервер по ключу (например, с -i файл_ключа) и повторите отсюда.", width=92))
        return
    if not any(re.match(r"include\s+.*sshd_config\.d", line.strip(), re.I) for line in read_lines(SSH_CONFIG_MAIN)):
        print(textwrap.fill("В /etc/ssh/sshd_config нет строки Include для sshd_config.d, поэтому отдельный файл настройки не подхватится. "
                            "Отключите вход по паролю вручную (PasswordAuthentication no в sshd_config).", width=92))
        return
    matches = ssh_config_hits(r"match\s")
    if matches:
        paint(33, "Внимание: в настройках sshd есть блоки Match (для отдельных пользователей или адресов). Они могут вести себя иначе:")
        for line in matches:
            print("  " + line)
    print(f"Текущее подключение: {client}, вход по ключу.")
    print(textwrap.fill("Вход по паролю закроется для всех пользователей этого сервера и для всех устройств и скриптов, "
                        "которые заходят паролем. Консоль хостера продолжит работать. Сейчас вы вошли по ключу, он останется рабочим.", width=92))
    if not confirm_yes("Отключить вход по паролю? Введи «да»: "):
        print("Отменено.")
        return
    for keyword in ("KbdInteractiveAuthentication", "ChallengeResponseAuthentication"):
        write_nopass_file(keyword)
        if sshd_config_valid():
            break
    else:
        SSH_NOPASS_FILE.unlink(missing_ok=True)
        print("sshd не принял новую настройку, ничего не изменено.")
        return
    subprocess.run(["systemd-run", "--quiet", "--collect", "--unit=" + SSH_NOPASS_UNIT,
                    f"--on-active={SSH_NOPASS_WINDOW + 30}s", str(MENU_FILE), "--ssh-password-restore"],
                   check=False, capture_output=True)
    if not reload_sshd():
        restore_password_login(announce=False)
        print("Не удалось перезагрузить sshd, настройка отменена.")
        return
    if password_login_open():
        restore_password_login(announce=False)
        print("Вход по паролю остаётся включённым: настройку перебивает другой файл. Настройка отменена. Найдено:")
        for line in ssh_config_hits(r"(passwordauthentication|kbdinteractiveauthentication|challengeresponseauthentication)\s+yes"):
            print("  " + line)
        return
    print()
    print(textwrap.fill("Теперь откройте НОВОЕ окно терминала и зайдите на сервер по ключу. "
                        "Если не получится, ничего не вводите: настройка сама вернётся.", width=92))
    if ask_yes_within(f"Зашли по ключу в новом окне? Введите «да» за {SSH_NOPASS_WINDOW} с: ",
                      "Зашли по ключу в новом окне? Введите «да»: ", SSH_NOPASS_WINDOW):
        stop_nopass_timer()
        print("Вход по паролю выключен. Вернуть: fw-menu → 2 → 6 → «Вернуть вход по паролю».")
    else:
        print("Подтверждения нет. Возвращаю вход по паролю.")
        restore_password_login()


def enable_password_login():
    restore_password_login()


def ssh_attempts(log):
    # По журналу sshd: адрес -> {"conns": множество (адрес, порт), "users": {логин: сколько раз}}. Подключение считается один раз.
    found = {}
    for line in log.splitlines():
        for pattern in SSH_ATTEMPT_PATTERNS:
            match = pattern.search(line)
            if match:
                user, address, port = match.groups()
                entry = found.setdefault(address, {"conns": set(), "users": {}})
                if port not in entry["conns"]:
                    entry["conns"].add(port)
                    entry["users"][user] = entry["users"].get(user, 0) + 1
                break
    return found


def short_owner(owner, width):
    """Сокращает только название («ИМЯ, СТРАНА, AS123»): страна и номер AS остаются целыми."""
    if len(owner) <= width:
        return owner
    name, sep, tail = owner.partition(", ")
    if not sep:
        return owner[:width - 1] + "…"
    room = width - len(tail) - 2
    return (name[:room - 1] + "…" if room > 1 else name[:1] + "…") + ", " + tail


SSH_ACCEPTED = re.compile(r"Accepted (\S+) for (\S+) from (\S+) port \d+")


def ssh_logins(log):
    """{(способ, пользователь, адрес): сколько раз} по строкам «Accepted ... for ... from ...» журнала sshd."""
    found = {}
    for line in log.splitlines():
        match = SSH_ACCEPTED.search(line)
        if match:
            key = match.groups()
            found[key] = found.get(key, 0) + 1
    return found


SSH_ACCEPTED_KEY = re.compile(r"Accepted publickey for (\S+) from (\S+) port (\d+) .*?(SHA256:\S+)")


def ssh_established_clients():
    """Множество (адрес, порт) клиентов, у которых сейчас открыто TCP-соединение с этим сервером."""
    clients = set()
    for line in probe_output("ss", "-Htn", "state", "established").splitlines():
        fields = line.split()
        if len(fields) >= 4:
            host, _, port = fields[-1].rpartition(":")
            if port.isdigit():
                clients.add((host.strip("[]").partition("%")[0], port))
    return clients


def key_logins(fingerprint, log):
    """[(пользователь, адрес, порт)] входов по ключу с этим отпечатком, по порядку журнала."""
    if not fingerprint:
        return []
    result = []
    for line in log.splitlines():
        match = SSH_ACCEPTED_KEY.search(line)
        if match and match.group(4) == fingerprint:
            result.append((match.group(1), match.group(2), match.group(3)))
    return result


def key_presence_lines(fingerprint, log, clients):
    """Строки для списка ключей: с каких адресов входили и в сети ли ключ сейчас."""
    logins = key_logins(fingerprint, log)
    if not logins:
        return []
    counts = {}
    for _user, address, _port in logins:
        counts[address] = counts.get(address, 0) + 1
    online = sorted({address for _user, address, port in logins if (address, port) in clients})
    lines = ["входили с адресов: " + ", ".join(f"{address} ({count})" for address, count in sorted(counts.items(), key=lambda item: -item[1]))]
    lines.append("сейчас в сети, адрес: " + ", ".join(online) if online else "сейчас не в сети")
    return lines


def show_ssh_logins():
    # Кто заходил на сервер за сутки: способ входа, пользователь, адрес. Видно и вход по паролю, и по ключу.
    import time
    log = ssh_login_log(time.time() - DAY)
    found = ssh_logins(log)
    print("Успешные входы по SSH за сутки (способ, пользователь, адрес, раз):")
    if not found:
        print("  нет или журнал sshd прочитать не удалось")
        return
    names = {"publickey": "по ключу", "password": "по паролю", "keyboard-interactive/pam": "по паролю (PAM)"}
    for (method, user, address), count in sorted(found.items(), key=lambda item: (-item[1], item[0])):
        print(f"  {names.get(method, method):<16} {user:<12} {address:<39} {count}")


def blocklist_password_note():
    # Список нужен против подбора паролей. Если sshd паролей не принимает, он защищает только дополнительно.
    return "" if password_login_open() else "вход по паролю на сервере отключён, список защищает дополнительно"


def blocklist_updated():
    # Как давно скачан список blocklist.de (по времени файла кэша); пусто, если файла нет.
    import time
    try:
        age = time.time() - (DIRECTORY / "scanner-cache" / "blocklist_ssh").stat().st_mtime
    except OSError:
        return ""
    if age < 3600:
        return "меньше часа назад"
    if age < 48 * 3600:
        return f"{int(age // 3600)} ч назад"
    return f"{int(age // 86400)} дн. назад"


def blocklist_listed(addresses):
    # Какие из адресов сейчас в наборах blocklist.de. Каждый набор читается один раз (параллельно): поиск через
    # `nft get element` по каждому адресу на ноде занимал около 0,3 с на адрес, то есть секунды на экран.
    parsed = {}
    for address in addresses:
        try:
            parsed[address] = ipaddress.ip_address(address)
        except ValueError:
            continue
    versions = sorted({value.version for value in parsed.values()})
    if not versions:
        return set()
    names = {4: "bl4", 6: "bl6"}
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(versions)) as pool:
        texts = dict(zip(versions, pool.map(
            lambda version: probe_output("nft", "-n", "list", "set", "inet", "fw", names[version], timeout=5), versions)))
    single, spans = {4: set(), 6: set()}, {4: [], 6: []}
    for version, text in texts.items():
        match = re.search(r"elements = \{(.*?)\}", text, re.S)
        for item in (match.group(1).split(",") if match else []):
            item = item.strip()
            try:
                if "-" in item:
                    low, _, high = item.partition("-")
                    spans[version].append((ipaddress.ip_address(low.strip()), ipaddress.ip_address(high.strip())))
                elif "/" in item:
                    network = ipaddress.ip_network(item, strict=False)
                    spans[version].append((network[0], network[-1]))
                elif item:
                    single[version].add(ipaddress.ip_address(item))
            except ValueError:
                continue
    return {name for name, value in parsed.items()
            if value in single[value.version] or any(low <= value <= high for low, high in spans[value.version])}


def show_ssh_attempts(say):
    # Нужен, когда вход только по ключам: пароли подобрать нельзя, но видно, кто пробует. True — блок показан.
    import time
    if password_login_open():
        return False
    print("\nПеребор на SSH")
    log = ssh_login_log(time.time() - DAY)
    if not log:
        say("Журнал sshd прочитать не удалось (нет journalctl и /var/log/auth.log).")
        return True
    found = ssh_attempts(log)
    if not found:
        say("Вход по паролю выключен. За последние сутки попыток входа с неверными данными в журнале sshd нет.")
        return True
    total = sum(len(entry["conns"]) for entry in found.values())
    say(f"Вход по паролю выключен, подобрать пароль нельзя. По журналу sshd за сутки: подключений с попыткой входа: {total}, "
        f"с разных адресов: {len(found)}. Самые активные (адрес, подключений, чей адрес, какие логины пробовали):")
    top = sorted(found.items(), key=lambda item: (-len(item[1]["conns"]), item[0]))[:10]
    owners = resolve_owners([address for address, _entry in top], "ssh", {})
    listed = blocklist_listed([address for address, _entry in top])
    for address, entry in top:
        users = ", ".join(user for user, _count in sorted(entry["users"].items(), key=lambda item: (-item[1], item[0]))[:3])
        print(f"  {address:<39} {len(entry['conns']):>5}  {short_owner(owners.get(address, 'неизвестно'), 40):<40}  {users}"
              + ("  · в blocklist.de" if address in listed else ""))
    if listed:
        say("Пометка «в blocklist.de»: адрес уже в списке и блокируется на портах SSH, пока список включён и применён.")
    return True


MOTD_STATE = DIRECTORY / "motd-notice"
MOTD_CACHE = DIRECTORY / "latest-version.json"
MOTD_DIR = Path("/etc/update-motd.d")
MOTD_HOOK = MOTD_DIR / "99-fw-update"
MOTD_PROFILE_HOOK = Path("/etc/profile.d/fw-update-notice.sh")
MOTD_TTL = 24 * 3600


def motd_hook_path():
    return MOTD_HOOK if MOTD_DIR.is_dir() else MOTD_PROFILE_HOOK


def motd_hook_text(path):
    head = "# Создан fw-menu: сообщает при входе, что вышла новая версия.\n"
    if path == MOTD_HOOK:
        return f"#!/bin/sh\n{head}[ -x {MENU_FILE} ] && {MENU_FILE} --motd 2>/dev/null\nexit 0\n"
    return head + f'case $- in *i*) [ "$(id -u)" = 0 ] && [ -x {MENU_FILE} ] && {MENU_FILE} --motd 2>/dev/null;; esac\n'


def write_motd_state(value):
    write_text_atomic(MOTD_STATE, value + "\n")


def enable_motd_notice():
    path = motd_hook_path()
    write_text_atomic(path, motd_hook_text(path))
    os.chmod(path, 0o755 if path == MOTD_HOOK else 0o644)
    write_motd_state("on")


def remove_motd_notice():
    for path in (MOTD_HOOK, MOTD_PROFILE_HOOK):
        try:
            path.unlink(missing_ok=True)
        except OSError:
            pass


def load_latest_cache():
    import time
    try:
        data = json.loads(MOTD_CACHE.read_text(encoding="utf-8"))
        version = str(data.get("version", ""))
    except (OSError, ValueError, AttributeError, TypeError, RecursionError):
        return "", 0.0
    if not VERSION_RE.fullmatch(version):
        version = ""  # не версия (в том числе число в тысячи цифр): как будто кэша нет
    try:
        checked = float(data.get("checked", 0))
    except (ValueError, TypeError, OverflowError):
        checked = 0.0
    if not 0 <= checked < 1e12 or checked > time.time() + 86400:  # nan, inf, отрицательные, нелепо большие и из будущего: как будто проверки не было
        checked = 0.0
    return version, checked


def save_latest_cache(version, checked):
    write_text_atomic(MOTD_CACHE, json.dumps({"version": version, "checked": checked}) + "\n")


def refresh_latest_version():
    import time
    version, _ = load_latest_cache()
    try:
        releases = parse_changelog(fetch_ref("main", "CHANGELOG.md"))
        if releases:
            version = releases[0]["version"]
    except OSError:
        pass
    try:
        save_latest_cache(version, time.time())
    except OSError:
        pass


def motd_notice():
    # Вызывается при входе по SSH: только читает кэш; устаревший кэш обновляется в фоне, вход не задерживается.
    import time
    version, checked = load_latest_cache()
    if time.time() - checked > MOTD_TTL:
        try:
            save_latest_cache(version, time.time())  # чтобы параллельные входы не запускали проверку одновременно
            subprocess.Popen([str(MENU_FILE), "--refresh-latest"], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL, start_new_session=True)
        except OSError:
            pass
    if version and VERSION_RE.fullmatch(version) and version_key(version) > version_key(FW_VERSION):
        print(f"\n\033[1;33m▶ Файрвол: вышла версия {version} (у вас {FW_VERSION}). Обновить: fw-menu → 5 → 2\033[0m\n")


def motd_state():
    try:
        return MOTD_STATE.read_text(encoding="utf-8").strip()
    except OSError:
        return ""


def ensure_motd_notice():
    # Уведомление включено всегда: хук создаётся при установке и при каждом запуске меню, а потерянный восстанавливается.
    # Старое состояние «off» (когда уведомление можно было выключить) больше ничего не значит.
    path = motd_hook_path()
    try:
        if path.is_file() and path.read_text(encoding="utf-8") == motd_hook_text(path) and motd_state() == "on":
            return
        enable_motd_notice()
    except OSError:
        return


def apply_rules():
    client = ssh_client()
    if client and not any(ipaddress.ip_address(client) in network for network in trusted_networks()):
        print("Сначала открой «Настроить доступ», выбери добавление доверенных IP и введи ssh.")
        return
    warn_reverse_proxy()
    ask_wide_networks()
    ask_private_networks()
    use_prerouting = ask_prerouting_hook()
    if input("Применить правила и включить ежедневное обновление? Введи «да»: ").strip().casefold() != "да":
        return
    lock_fd = os.open(DIRECTORY / ".apply.lock", os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        os.close(lock_fd)
        print("Применение уже идёт в другом окне.")
        return
    try:
        _apply_rules_locked(use_prerouting)
    finally:
        os.close(lock_fd)


def _apply_rules_locked(use_prerouting):
    import uuid
    if not clear_stale_rollbacks():
        print("Новое применение не начато: сначала нужно разобрать прошлое. Повтори позже или смотри «Журнал ошибок».")
        return
    try:
        timeout = confirm_timeout()
    except ValueError as error:
        print(f"Применение не начато: {error}. Правила не менялись.")
        return
    token = uuid.uuid4().hex
    state = DIRECTORY / (".rollback-" + token)
    staging = DIRECTORY / (".fw-staging-" + token)
    try:
        staging.mkdir(mode=0o700)
        (staging / ".incomplete").write_text("1\n")
        os.rename(staging, state)  # каталог появляется под именем отката сразу с меткой «снимок не снят»
    except OSError as error:
        shutil.rmtree(staging, ignore_errors=True)
        print(f"Применение не начато: не удалось подготовить откат ({error}). Правила не менялись.")
        return
    committed = False
    unit = "fw-rollback-" + token
    confirm_unit = unit + "-confirm"
    try:
        save_settings(state / "settings")
        if use_prerouting:
            save_hook("prerouting")  # после снимка настроек: откат вернёт прежний local.conf
            print("Хук фильтра переключён на prerouting.")
        if quiet("nft", "list", "table", "inet", "fw"):
            old = command_output("nft", "-s", "list", "table", "inet", "fw")
            (state / "active.nft").write_text("add table inet fw\ndelete table inet fw\n" + old,
                                              encoding="utf-8")
        snapshot = DIRECTORY / "fw.nft"
        if snapshot.exists():
            shutil.copy2(snapshot, state / "fw.nft")
        count_snapshot = DIRECTORY / "geo.count"
        if count_snapshot.exists():
            shutil.copy2(count_snapshot, state / "geo.count")
        addrs_snapshot = DIRECTORY / "geo.addrs"
        if addrs_snapshot.exists():
            shutil.copy2(addrs_snapshot, state / "geo.addrs")
        result_snapshot = DIRECTORY / "last-result"
        if result_snapshot.exists():
            shutil.copy2(result_snapshot, state / "last-result")
        (state / ".incomplete").unlink()  # снимки сняты: дальше откат возвращает всё как раньше
        subprocess.run(["systemd-run", "--quiet", "--collect", "--unit=" + unit,
                        "--timer-property=AccuracySec=1s", "--on-active=15min", str(MENU_FILE), "--rollback", token],
                       check=True)
        env = {**os.environ, "FW_PENDING": "1"}
        if subprocess.run([str(DIRECTORY / "update-fw.sh")], env=env, check=False).returncode:
            raise RuntimeError("обновление завершилось с ошибкой")
        subprocess.run(["systemd-run", "--quiet", "--collect", "--unit=" + confirm_unit,
                        "--timer-property=AccuracySec=1s", "--on-active=" + str(timeout) + "s", str(MENU_FILE), "--rollback", token],
                       check=True)
        run("systemctl", "stop", unit + ".timer")
        if not ask_confirmation(timeout):
            print("Подтверждение не получено. Восстанавливаю прежние правила.")
            rollback_rules(token, locked=True)
            run("systemctl", "stop", confirm_unit + ".timer")
            paint(33, "ИТОГ: ОТМЕНЕНО — подтверждение не получено, возвращены прежние правила")
            return
        confirmed = state.is_dir()
        if confirmed:
            os.replace(DIRECTORY / "fw.nft.pending", DIRECTORY / "fw.nft")
            os.replace(DIRECTORY / "geo.count.pending", DIRECTORY / "geo.count")
            if (DIRECTORY / "geo.addrs.pending").exists():
                os.replace(DIRECTORY / "geo.addrs.pending", DIRECTORY / "geo.addrs")
            if not NFT_DROPIN.exists():
                NFT_DROPIN.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
                subprocess.run(["install", "-m", "0644", str(DIRECTORY / "nftables-restore.conf"), str(NFT_DROPIN)], check=True)
                subprocess.run(["systemctl", "daemon-reload"], check=True)
            save_confirmed_settings()
            drop_state(state)
            committed = True
        run("systemctl", "stop", confirm_unit + ".timer")
        if not confirmed:
            paint(33, "ИТОГ: ОТМЕНЕНО — время подтверждения истекло, прежние правила уже восстановлены")
            return
        if run("systemctl", "enable", "fw-update.service") and run("systemctl", "enable", "--now", "fw-update.timer"):
            print("Правила подтверждены. Таймер включён.")
            # Через минуту, уже без lock применения: update-fw.sh --blocklist при занятом .apply.lock отказывается работать.
            subprocess.run(["systemctl", "stop", "fw-blocklist-*.timer"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
            subprocess.run(["systemd-run", "--quiet", "--collect", f"--unit=fw-blocklist-{int(datetime.datetime.now().timestamp())}", "--on-active=1min",
                            str(UPDATER), "--blocklist"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
            result = last_result()
            if result == "ok":
                paint(32, "ИТОГ: ВСЁ В ПОРЯДКЕ — правила применены и подтверждены, таймер включён")
            elif result == "warn":
                paint(33, "ИТОГ: ЕСТЬ ЗАМЕЧАНИЯ — правила применены и подтверждены, таймер включён; причины выше и в «Журнале ошибок»")
            else:
                paint(33, "ИТОГ: правила применены и подтверждены, таймер включён; итог проверки источников не определён")
            reconcile_reinstall_guard()
        else:
            paint(31, "ИТОГ: ОШИБКА — правила подтверждены, но включить таймер не удалось")
    except (OSError, RuntimeError, ValueError, subprocess.CalledProcessError, KeyboardInterrupt) as error:
        if committed:
            print(f"Ошибка после подтверждения: {error}.")
            run("systemctl", "stop", unit + ".timer")
            run("systemctl", "stop", confirm_unit + ".timer")
            paint(31, "ИТОГ: ОШИБКА — правила применены и подтверждены, но последний шаг не завершён "
                      "(возможно, не включился таймер обновления); смотри «Журнал ошибок»")
            return
        interrupted = isinstance(error, KeyboardInterrupt)
        print("\nПрименение прервано (Ctrl+C). Восстанавливаю прежние правила." if interrupted
              else f"Ошибка применения: {error}. Восстанавливаю прежние правила.")
        try:
            rollback_rules(token, locked=True)
        except (OSError, subprocess.CalledProcessError) as rollback_error:
            print(f"Откат не удался: {rollback_error}. Таймер отката остаётся и повторит его позже.")
            paint(31, "ИТОГ: ОШИБКА — откат не завершён, таймер отката повторит его (смотри «Журнал ошибок»)")
            return
        for stopped in (unit, confirm_unit):  # таймера отката или подтверждения может ещё не быть: без шума systemctl
            subprocess.run(["systemctl", "stop", stopped + ".timer"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
        if interrupted:
            paint(33, "ИТОГ: ОТМЕНЕНО — применение прервано, прежние правила действуют")
        else:
            paint(31, "ИТОГ: ОШИБКА — применение не удалось, прежние правила действуют")


def remove_rules():
    lock_fd = os.open(DIRECTORY / ".apply.lock", os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        os.close(lock_fd)
        print("Применение уже идёт в другом окне.")
        return
    try:
        _remove_rules_locked()
    finally:
        os.close(lock_fd)


def _remove_rules_locked():
    print("Будут удалены геофильтр, блокировки сканеров и ограничения доступа из таблицы inet fw.")
    if input("Удалить правила и автообновление? Введи «да»: ").strip().casefold() != "да":
        return
    if not run("systemctl", "disable", "--now", "fw-update.timer", "fw-update.service"):
        print("Проверь состояние службы и таймера. Команда удаления правил не запускалась.")
        return

    # Висящий откат вернул бы удалённые правила: гасим его таймеры и убираем каталоги отката.
    subprocess.run(["systemctl", "stop", "fw-rollback-*.timer", "fw-blocklist-*.timer"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
    for item in DIRECTORY.glob(".rollback-*"):
        if item.is_dir() and re.fullmatch(r"[0-9a-f]{32}", item.name[len(".rollback-"):]):
            drop_state(item)
    (DIRECTORY / "fw.nft").unlink(missing_ok=True)
    (DIRECTORY / "fw.nft.pending").unlink(missing_ok=True)
    (DIRECTORY / "geo.count.pending").unlink(missing_ok=True)
    (DIRECTORY / "geo.addrs.pending").unlink(missing_ok=True)
    NFT_DROPIN.unlink(missing_ok=True)
    run("systemctl", "daemon-reload")
    directory_fd = os.open(DIRECTORY, os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.flock(directory_fd, fcntl.LOCK_EX)
        result = subprocess.run(["nft", "-j", "list", "tables"],
                                text=True, capture_output=True, check=False)
        if result.returncode:
            print(f"Автообновление отключено. Не удалось прочитать таблицы nft: {result.stderr.strip()}")
            return
        tables = [entry["table"] for entry in json.loads(result.stdout)["nftables"] if "table" in entry]
        if any(table["family"] == "inet" and table["name"] == "fw" for table in tables):
            if not run("nft", "delete", "table", "inet", "fw"):
                print("Автообновление отключено. Проверь ошибку nft перед повторной попыткой.")
                return
            print("Таблица inet fw удалена. Автообновление отключено.")
        else:
            print("Таблица inet fw уже отсутствует. Автообновление отключено.")
    finally:
        os.close(directory_fd)
    print("Чтобы снова загрузить правила и включить таймер, открой «Проверить и применить правила».")


def configure_api():
    values = input("TCP-порты управления через пробел (Enter — отмена): ").split()
    if not values:
        return
    if any(not re.fullmatch(r"[0-9]{1,5}", value) or not 1 <= int(value) <= 65535 for value in values):
        raise ValueError("укажи порты от 1 до 65535")
    ports = list(dict.fromkeys(str(int(value)) for value in values))

    values = input("Разрешённые IPv4, IPv6 или подсети через пробел: ").split()
    if not values:
        print("Для ограничения доступа укажи хотя бы один адрес.")
        return
    networks = dict.fromkeys(parse_network(value) for value in values)
    session = ssh_session_sockets()
    ssh_now = {str(port) for port in ssh_ports()} | ({str(session[0][1])} if session and session[0][1] else set())
    if set(ports) & ssh_now:
        raise ValueError("порт SSH нельзя указывать среди портов управления: SSH остался бы открыт только адресам из этого списка, "
                         "а обновление правил такой выбор отклоняет. Укажи другие порты")

    addresses = [network_text(network) for network in networks]
    port_list, address_list = " ".join(ports), " ".join(addresses)
    print(f"Разрешённые источники для TCP {port_list}: {', '.join(addresses)}")
    if input("Сохранить настройки на этой ноде? Введи «да»: ").strip().casefold() != "да":
        return

    begin, end = "# BEGIN FW-MENU API", "# END FW-MENU API"
    managed_block = re.compile(r"(?ms)^" + re.escape(begin) + r"\n(?:(?!" + re.escape(begin) + r").)*?^" + re.escape(end) + r"(?:\n|$)")
    with (DIRECTORY / ".api.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        current = LOCAL_CONFIG.read_text(encoding="utf-8") if LOCAL_CONFIG.exists() else ""
        current, count = managed_block.subn("", current)
        if count > 1 or begin in current or end in current:
            raise ValueError("проверь границы блока FW-MENU API в local.conf")
        prefix = current.rstrip("\n") + "\n\n" if current.rstrip("\n") else ""
        updated = (
            f"{prefix}{begin}\nAPI_PORTS={shlex.quote(port_list)}\n"
            f"API_ALLOW={shlex.quote(address_list)}\n{end}\n"
        )
        write_text_atomic(LOCAL_CONFIG, updated)
    print("Настройки порта управления сохранены. Дальше открой «Проверить и применить правила».")


SSH_BEGIN, SSH_END = "# BEGIN FW-MENU SSH", "# END FW-MENU SSH"


def admin_address():
    # Адрес, с которого ты сейчас подключён по SSH ("" — определить не удалось: консоль хостера и т. п.).
    def valid(value):
        try:
            address = ipaddress.ip_address(value.strip("[]"))
            return str(getattr(address, "ipv4_mapped", None) or address)
        except ValueError:
            return ""
    client = valid(os.environ.get("SSH_CONNECTION", "").partition(" ")[0])
    if client:
        return client
    for command in (("who", "-m", "--ips"), ("who", "am", "i")):
        match = re.search(r"\(([^()]*)\)\s*$", probe_output(*command).strip())
        client = valid(match.group(1)) if match else ""
        if client:
            return client
    # sudo сбрасывает SSH_CONNECTION: ищем сокет sshd по цепочке родительских процессов.
    pids, pid = set(), os.getppid()
    for _ in range(32):
        if pid <= 1 or pid in pids:
            break
        pids.add(pid)
        try:
            pid = int(Path(f"/proc/{pid}/stat").read_text().split(") ", 1)[1].split()[1])
        except (OSError, ValueError, IndexError):
            break
    for line in probe_output("ss", "-Htnp", "state", "established").splitlines():
        fields = line.split()
        if len(fields) > 4 and "sshd" in line and any(f"pid={item}," in line for item in pids):
            client = valid(fields[-2].rsplit(":", 1)[0])
            if client:
                return client
    return ""


def lan_allow_networks():
    script = ('source "$1/fw.conf"; [ -f "$1/local.conf" ] && source "$1/local.conf"; '
              'printf "%s" "${LAN_ALLOW-}"')
    result = []
    for item in probe_output("bash", "-c", script, "fw-menu", str(DIRECTORY)).replace(",", " ").split():
        try:
            result.append(ipaddress.ip_network(item, strict=False))
        except ValueError:
            continue
    return result


def admin_protection(address):
    # Где адрес уже пропускается раньше SSH-правила: "в доверенных", "в LAN_ALLOW" или "" (лимит его заденет).
    ip = ipaddress.ip_address(address)
    if any(ip in network for network in trusted_networks() if network.version == ip.version):
        return "в доверенных"
    names = set(trusted_names())
    try:
        cached = (DIRECTORY / "ddns-cache.txt").read_text(encoding="utf-8").splitlines()
    except OSError:
        cached = []
    for line in cached:
        fields = line.split()
        if len(fields) >= 2 and fields[0].lower() in names:
            try:
                if ipaddress.ip_address(fields[1]) == ip:
                    return "в доверенных (DDNS-имя)"
            except ValueError:
                continue
    if any(ip in network for network in lan_allow_networks() if network.version == ip.version):
        return "в LAN_ALLOW"
    return ""


LAYOUT_FIX = str.maketrans("qwertyuiop[]asdfghjkl;'zxcvbnm,.", "йцукенгшщзхъфывапролджэячсмитьбю")


def explain_unclear_answer(raw, options):
    # Почему вопрос задан ещё раз. Ответ, набранный в английской раскладке («lf» вместо «да»), узнаём и говорим об этом прямо.
    if not raw:
        return textwrap.fill(f"Ответ пустой, поэтому вопрос задан ещё раз. Нужно: {options}.", width=92)
    text = f"Ответ «{raw}» не понят, поэтому вопрос задан ещё раз. Нужно: {options}."
    fixed = raw.casefold().translate(LAYOUT_FIX)
    if fixed != raw.casefold() and fixed in ("да", "нет", "отмена"):
        text += (f" Похоже, включена английская раскладка: «{raw}» в ней то же, что «{fixed}». "
                 "Переключи раскладку и введи слово заново.")
    return textwrap.fill(text, width=92)


def confirm_yes(prompt):
    # «да» — продолжить; «нет» или Enter — отмена; всё остальное не угадываем, а спрашиваем снова и объясняем почему.
    while True:
        raw = input(prompt).strip()
        answer = raw.casefold()
        if answer == "да":
            return True
        if answer in ("", "нет", "отмена"):
            return False
        print(explain_unclear_answer(raw, "«да» (сохранить) или «нет» / Enter (отмена)"))


def ask_admin_for_ssh_limit(rate):
    # Возвращает ("ok" | "exposed" | "unknown" | "cancel", адрес). Ответ «да» или «нет» обязателен: Enter ничего не решает.
    address = admin_address()
    if not address:
        paint(33, "Внимание: адрес, с которого ты подключён, определить не удалось (консоль хостера или нестандартный вход).")
        print(textwrap.fill("Убедись, что твой адрес есть в доверенных (пункт «Показать доверенные адреса»): иначе при быстрых "
                            "подключениях можно временно заблокировать самого себя (обычно хватает минуты паузы).", width=92))
        return "unknown", ""
    where = admin_protection(address)
    if where:
        print(f"Ты подключён с {address}: он {where}, лимит тебе не помешает.")
        return "ok", address
    paint(33, f"Внимание: ты сейчас подключён с адреса {address}, его нет в списке доверенных.")
    print(textwrap.fill(f"Если ты сам сделаешь больше {rate} новых подключений за минуту (scp, rsync, несколько окон), "
                        "лишние подключения с этого адреса будут отбрасываться (обычно хватает минуты паузы). Доверенные адреса лимитом не затрагиваются.", width=92))
    if ":" in address:
        print(textwrap.fill("IPv6: лимит считается по всей подсети /64, а в доверенные попадёт только этот адрес. "
                            "Если провайдер часто меняет адрес, добавь подсеть вручную.", width=92))
    while True:
        raw = input(f"Добавить {address} в доверенные? Введи «да», «нет» или «отмена»: ").strip()
        answer = raw.casefold()
        if answer == "да":
            with (DIRECTORY / ".trusted.lock").open("a") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX)
                network = parse_network(address)
                if network not in set(trusted_networks()):
                    append_entries(TRUSTED, [network_text(network)])
            print(f"Адрес {address} добавлен в trusted.txt. Он начнёт действовать при применении правил.")
            return "ok", address
        if answer == "нет":
            return "exposed", address
        if answer == "отмена":
            return "cancel", address
        print(explain_unclear_answer(raw, "«да», «нет» или «отмена»; Enter здесь ничего не решает"))


def ssh_admin_warning(rate):
    # Строка для «Статуса файрвола»: лимит включён, а адрес этого подключения не в доверенных.
    address = admin_address()
    if not address or admin_protection(address):
        return ""
    return textwrap.fill(f"Внимание: ты подключён с {address}, его нет в доверенных: лимит SSH ({rate} в минуту) может "
                         "заблокировать тебя при быстрых подключениях. Добавь адрес: «Настроить доступ» → "
                         "«Добавить доверенные IP или подсети» → ssh.", width=92)




def ssh_rate_setting():
    """Действующее значение SSH_RATE_LIMIT и SSH_PORTS из fw.conf и local.conf."""
    script = ('source "$1/fw.conf"; [ -f "$1/local.conf" ] && source "$1/local.conf"; '
              'printf "%s\\n%s\\n" "${SSH_RATE_LIMIT:-0}" "${SSH_PORTS-}"')
    values = (probe_output("bash", "-c", script, "fw-menu", str(DIRECTORY)).splitlines() + ["0", ""])[:2]
    return (int(values[0]) if values[0].isdigit() else 0), values[1].split()


def configure_ssh_limit():
    rate, ports = ssh_rate_setting()
    shown = ports or ssh_ports()
    print(textwrap.fill("Ограничение частоты новых подключений к SSH: с одного адреса пропускается не больше "
                        "заданного числа новых подключений в минуту, лишние отбрасываются. Уже открытые сессии, "
                        "доверенные адреса и LAN_ALLOW не затрагиваются; через минуту доступ возвращается сам.", width=92))
    print(f"Порты SSH: {', '.join(str(port) for port in shown)}" + (" (заданы в SSH_PORTS)" if ports else " (определены автоматически)"))
    print(f"Сейчас: {'выключено' if not rate else f'не больше {rate} новых подключений в минуту'}")
    print(textwrap.fill("Осторожно: при плохой связи один вход может отправить несколько пакетов подряд, "
                        "поэтому порог должен быть щедрым. Рекомендуется 20. Если вы часто открываете много сессий "
                        "сразу (rsync, ansible, autossh), поставьте больше.", width=92))
    answer = input("Новых подключений в минуту (число от 5, 0 — выключить, Enter — отмена): ").strip()
    if not answer:
        return
    if not re.fullmatch(r"[0-9]{1,4}", answer) or (0 < int(answer) < 5):
        raise ValueError("укажи число от 5 до 9999 или 0, чтобы выключить")
    value = int(answer)
    if value == rate:
        print("Это уже действующее значение, ничего не меняю.")
        return
    exposure, admin = ask_admin_for_ssh_limit(value) if value else ("ok", "")
    if exposure == "cancel":
        print("Отменено, настройка не изменена.")
        return
    print("Будет сохранено: " + ("ограничение выключено." if not value else f"не больше {value} новых подключений в минуту."))
    if not confirm_yes("Сохранить настройку на этой ноде? Введи «да» или «нет»: "):
        print("Отменено, настройка не изменена.")
        return
    managed_block = re.compile(r"(?ms)^" + re.escape(SSH_BEGIN) + r"\n(?:(?!" + re.escape(SSH_BEGIN) + r").)*?^" + re.escape(SSH_END) + r"(?:\n|$)")
    with (DIRECTORY / ".api.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        current = LOCAL_CONFIG.read_text(encoding="utf-8") if LOCAL_CONFIG.exists() else ""
        current, count = managed_block.subn("", current)
        if count > 1 or SSH_BEGIN in current or SSH_END in current:
            raise ValueError("проверь границы блока FW-MENU SSH в local.conf")
        prefix = current.rstrip("\n") + "\n\n" if current.rstrip("\n") else ""
        write_text_atomic(LOCAL_CONFIG, f"{prefix}{SSH_BEGIN}\nSSH_RATE_LIMIT={value}\n{SSH_END}\n")
    print("Настройка сохранена. Дальше открой «Проверить и применить правила»: проверка без применения, "
          "затем применение с подтверждением и автооткатом.")
    if exposure == "exposed":
        paint(33, f"Внимание: адрес {admin}, с которого ты работаешь, не в доверенных: лимит может временно заблокировать тебя (обычно хватает минуты паузы).")
    elif exposure == "unknown":
        paint(33, "Внимание: адрес этого подключения не определён: проверь, что он есть в доверенных.")


BLOCKLIST_BEGIN, BLOCKLIST_END = "# BEGIN FW-MENU BLOCKLIST", "# END FW-MENU BLOCKLIST"


def blocklist_setting():
    # Действующее BLOCKLIST_SSH из fw.conf и local.conf.
    script = 'source "$1/fw.conf"; [ -f "$1/local.conf" ] && source "$1/local.conf"; printf "%s" "${BLOCKLIST_SSH:-1}"'
    return probe_output("bash", "-c", script, "fw-menu", str(DIRECTORY)).strip() == "1"


def configure_blocklist_ssh():
    enabled = blocklist_setting()
    print(textwrap.fill("Список blocklist.de: адреса, которых за последние 48 часов заметили в переборе SSH на чужих серверах "
                        "(отчёты присылают администраторы по всему миру). Если включить, такие адреса не смогут подключаться "
                        "к портам SSH этой ноды. Другие порты не затрагиваются; доверенные адреса и LAN_ALLOW пропускаются раньше. "
                        "Список обновляется каждые 6 часов (пока включено автообновление) и при суточном обновлении правил.", width=92))
    print(textwrap.fill("Осторожно: под одним адресом бывает много людей (мобильный интернет, общий NAT), и если на нём кто-то "
                        "перебирал пароли, адрес попадёт в список вместе со всеми. Свой адрес для входа добавьте в доверенные.", width=92))
    print(f"Сейчас: {'включено' if enabled else 'выключено'}")
    if enabled and blocklist_password_note():
        print(textwrap.fill("Вход по паролю на сервере отключён, подбор паролей здесь не сработает: список защищает дополнительно "
                            "(он сокращает шум в журнале и лишние подключения).", width=92))
    value = 0 if enabled else 1
    if not confirm_yes(("Выключить" if enabled else "Включить") + " блокировку адресов из blocklist.de на SSH? Введи «да» или «нет»: "):
        print("Отменено, настройка не изменена.")
        return
    managed_block = re.compile(r"(?ms)^" + re.escape(BLOCKLIST_BEGIN) + r"\n(?:(?!" + re.escape(BLOCKLIST_BEGIN) + r").)*?^" + re.escape(BLOCKLIST_END) + r"(?:\n|$)")
    with (DIRECTORY / ".api.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        current = LOCAL_CONFIG.read_text(encoding="utf-8") if LOCAL_CONFIG.exists() else ""
        current, count = managed_block.subn("", current)
        if count > 1 or BLOCKLIST_BEGIN in current or BLOCKLIST_END in current:
            raise ValueError("проверь границы блока FW-MENU BLOCKLIST в local.conf")
        prefix = current.rstrip("\n") + "\n\n" if current.rstrip("\n") else ""
        write_text_atomic(LOCAL_CONFIG, f"{prefix}{BLOCKLIST_BEGIN}\nBLOCKLIST_SSH={value}\n{BLOCKLIST_END}\n")
    print("Настройка сохранена. Дальше открой «Проверить и применить правила»: проверка без применения, "
          "затем применение с подтверждением и автооткатом.")


def command_output(*command):
    return subprocess.run(command, text=True, stdout=subprocess.PIPE, check=True).stdout


def installed_tables():
    entries = json.loads(command_output("nft", "-j", "list", "tables"))["nftables"]
    return {(entry["table"]["family"], entry["table"]["name"]) for entry in entries if "table" in entry}


def management_rule(line):
    match = re.fullmatch(
        r"tcp dport (\d+|\{\s*\d+(?:\s*,\s*\d+)*\s*\}) (ip6?) saddr != "
        r'(@ap[46]) (?:counter )?drop(?: comment "api-lock")?',
        line,
    )
    if not match:
        return None
    ports = tuple(sorted(map(int, re.findall(r"\d+", match[1]))))
    return ports, match[2], match[3]


def guard_matches_current_rules():
    table = json.loads(command_output("nft", "-j", "-t", "list", "table", "inet", REINSTALL_GUARD))
    chains = [entry["chain"]["name"] for entry in table["nftables"] if "chain" in entry]
    if chains != ["input"]:
        return False
    guard = command_output("nft", "-s", "list", "chain", "inet", REINSTALL_GUARD, "input")
    current = command_output("nft", "-s", "list", "chain", "inet", "fw", "input")
    guard_lines = [line.strip() for line in guard.splitlines()]
    guard_rules = set()
    for line in guard_lines:
        if not line or line == "}" or line.startswith(("table ", "chain ", "type ")):
            continue
        if line in {'iif "lo" accept', 'iifname "lo" accept'}:
            continue
        rule = management_rule(line)
        if not rule:
            return False
        guard_rules.add(rule)
    if {rule[1:] for rule in guard_rules} != {("ip", "@ap4"), ("ip6", "@ap6")}:
        return False
    current_rules = {rule for line in current.splitlines() if (rule := management_rule(line.strip()))}
    if current_rules != guard_rules:
        return False
    for name in ("ap4", "ap6"):
        old = command_output("nft", "-s", "list", "set", "inet", REINSTALL_GUARD, name).splitlines()[1:-1]
        new = command_output("nft", "-s", "list", "set", "inet", "fw", name).splitlines()[1:-1]
        if old != new:
            return False
    return True


def reconcile_reinstall_guard():
    try:
        if ("inet", REINSTALL_GUARD) not in installed_tables():
            return
        fd = os.open(DIRECTORY, os.O_RDONLY | os.O_DIRECTORY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            if not guard_matches_current_rules():
                print("Временная защита оставлена: порты или списки доступа отличаются.")
                return
            subprocess.run(["nft", "delete", "table", "inet", REINSTALL_GUARD], check=True)
        finally:
            os.close(fd)
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as error:
        print(f"Временная защита оставлена: проверка или удаление не завершились ({error}).")
        return
    print("Временная защита удалена. Ограничения портов управления действуют в inet fw.")


def api_lock_rules():
    chain = command_output("nft", "-s", "list", "chain", "inet", "fw", "input")
    return [line.strip() for line in chain.splitlines() if 'comment "api-lock"' in line]


def nft_batch(batch, check=False):
    command = ["nft", "-c", "-f", "-"] if check else ["nft", "-f", "-"]
    subprocess.run(command, input=batch, text=True, check=True)


def file_size(path):
    try:
        info = path.stat()
    except (FileNotFoundError, NotADirectoryError):
        return None
    return info.st_size if stat.S_ISREG(info.st_mode) else None


def format_size(size):
    for unit in ("Б", "КиБ", "МиБ", "ГиБ", "ТиБ"):
        if size < 1024 or unit == "ТиБ":
            break
        size /= 1024
    value = f"{size:.1f}".removesuffix(".0").replace(".", ",")
    return f"{value} {unit}"


def file_inventory():
    scanner_cache = DIRECTORY / "scanner-cache"
    local_trusted = DIRECTORY / "trusted.local.txt"
    sections = (
        ("Настройки и списки", (
            ("Основные настройки", DIRECTORY / "fw.conf"),
            ("Локальные настройки ноды", LOCAL_CONFIG),
            ("Доверенные IP", TRUSTED),
            ("Дополнительный список доверенных IP", local_trusted),
            ("ASN", ASN_FILE),
            ("Выбор пресетов", PRESETS_FILE),
            ("Свои списки с GitHub", SOURCES),
            ("Ручные блокировки", EXTRA),
        )),
        ("Скрипты и правила", (
            ("Скрипт обновления", UPDATER),
            ("Меню", MENU_FILE),
            ("Сохранённые правила nftables", DIRECTORY / "fw.nft"),
            ("Журнал ошибок обновления", ERROR_LOG),
        )),
        ("Автообновление", (
            ("Служба", SERVICE_FILE),
            ("Таймер", TIMER_FILE),
            ("Своё расписание", SCHEDULE_FILE),
        )),
    )
    cache_groups = []
    for label, folder, pattern in (("Сканеры", scanner_cache, "*"), ("ASN", DIRECTORY, "asn_AS*.cache")):
        paths = sorted(path for path in folder.glob(pattern) if not path.name.startswith("."))
        cache_groups.append((label, folder, paths))
    paths = [path for _, group in sections for _, path in group]
    paths.extend(path for _, _, group in cache_groups for path in group)
    sizes = {path: file_size(path) for path in paths}
    return sections, cache_groups, sizes


def show_file_paths():
    sections, cache_groups, sizes = file_inventory()
    optional = {
        LOCAL_CONFIG: "локальные настройки не заданы",
        DIRECTORY / "trusted.local.txt": "дополнительный список не используется",
        SCHEDULE_FILE: "время через меню не задано",
        PRESETS_FILE: "включены все штатные пресеты",
        SOURCES: "свои списки не добавлены",
        ERROR_LOG: "ошибок не было",
    }
    total = sum(size for size in sizes.values() if size is not None)
    for heading, paths in sections:
        print(f"\n{heading}")
        for label, path in paths:
            size = sizes[path]
            if size is None:
                state = optional.get(path, "файл пока отсутствует")
            else:
                state = format_size(size)
            print(f"  {label} — {path} ({state})")
    print("\nКэш загруженных списков")
    for label, folder, paths in cache_groups:
        names = []
        subtotal = 0
        for path in paths:
            size = sizes[path]
            if size is not None:
                names.append(f"{path.name} ({format_size(size)})")
                subtotal += size
        print(f"  {label} — {folder} (файлов {len(names)}, {format_size(subtotal)})")
        if names:
            print(textwrap.fill(", ".join(names), width=76, initial_indent="    ", subsequent_indent="    "))
    print(f"\nВсего по списку — {format_size(total)}")


def reload_timer(was_active):
    return run("systemctl", "daemon-reload") and (
        not was_active or run("systemctl", "restart", "fw-update.timer")
    )


def systemd_properties(unit, *names):
    command = ["systemctl", "--no-pager", "show", unit]
    for name in names:
        command.extend(["-p", name])
    output = command_output(*command)
    return dict(line.split("=", 1) for line in output.splitlines() if "=" in line)


def unit_startup_status(state):
    return {"enabled": "включён", "enabled-runtime": "включён до перезагрузки",
            "disabled": "выключен", "masked": "заблокирован",
            "static": "управляется другой службой"}.get(state, "не определён")


def show_schedule_status():
    properties = systemd_properties("fw-update.timer", "ActiveState", "UnitFileState", "NextElapseUSecRealtime")
    print(f"Автозапуск таймера — {unit_startup_status(properties.get('UnitFileState'))}")
    active_state = properties.get("ActiveState")
    status = {
        "active": "активен",
        "inactive": "неактивен",
        "failed": "ошибка",
        "activating": "запускается",
        "deactivating": "останавливается",
    }.get(active_state, "не определён")
    print(f"Статус таймера — {status}")
    stamp = properties.get("NextElapseUSecRealtime", "")
    match = re.search(r"([0-9]{4})-([0-9]{2})-([0-9]{2}) ([0-9]{2}:[0-9]{2}:[0-9]{2})(?: (\S+))?$", stamp)
    next_run = "не запланировано"
    if active_state == "active" and match:
        year, month, day, clock, zone = match.groups()
        next_run = f"{day}.{month}.{year} в {clock}"
        if zone:
            next_run += f" ({'МСК' if zone == 'MSK' else zone})"
    print(f"Следующее обновление — {next_run}")
    return properties


def configure_schedule():
    if not TIMER_FILE.is_file():
        raise ValueError(f"файл таймера отсутствует: {TIMER_FILE}")
    show_schedule_status()
    print("Раз в сутки: время ЧЧ:ММ по часам VPS. Чаще: число часов — 2, 3, 4, 6, 8 или 12 (каждые N часов).")
    value = input("Введи время, число часов, «сброс» для штатного графика или Enter для отмены: ").strip().casefold()
    if not value:
        return
    hours = re.fullmatch(r"(?:каждые\s+)?(\d{1,2})(?:\s*(?:ч|час|часа|часов))?", value)
    if hours and not re.fullmatch(r"(?:[01][0-9]|2[0-3]):[0-5][0-9]", value):
        if int(hours[1]) not in (2, 3, 4, 6, 8, 12):
            raise ValueError("частота: 2, 3, 4, 6, 8 или 12 часов (меньше нельзя: каждое обновление скачивает списки)")
        value = f"every:{int(hours[1])}"
    elif value != "сброс" and not re.fullmatch(r"(?:[01][0-9]|2[0-3]):[0-5][0-9]", value):
        raise ValueError("введи время ЧЧ:ММ от 00:00 до 23:59 или число часов: 2, 3, 4, 6, 8, 12")
    if input("Сохранить расписание? Введи «да»: ").strip().casefold() != "да":
        return

    with (DIRECTORY / ".schedule.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        previous = SCHEDULE_FILE.read_text(encoding="utf-8") if SCHEDULE_FILE.exists() else None
        active = run("systemctl", "is-active", "--quiet", "fw-update.timer")
        if value == "сброс":
            SCHEDULE_FILE.unlink(missing_ok=True)
        else:
            SCHEDULE_FILE.parent.mkdir(mode=0o755, exist_ok=True)
            calendar = f"0/{value[6:]}:00:00" if value.startswith("every:") else f"{value}:00"
            write_text_atomic(SCHEDULE_FILE, f"[Timer]\nOnCalendar=\nOnCalendar=*-*-* {calendar}\n"
                                             "RandomizedDelaySec=0\nAccuracySec=1s\n")
        try:
            if not reload_timer(active):
                raise RuntimeError("systemd не принял расписание")
        except (OSError, RuntimeError, KeyboardInterrupt) as error:
            if previous is None:
                SCHEDULE_FILE.unlink(missing_ok=True)
            else:
                write_text_atomic(SCHEDULE_FILE, previous)
            print(f"Прежний файл расписания восстановлен ({error}).")
            if not reload_timer(active):
                print("Проверь состояние fw-update.timer: systemd не подтвердил перезагрузку.")
            return
    print("Расписание сохранено." if value != "сброс" else "Штатное расписание восстановлено.")
    show_schedule_status()


def write_uninstall_restore(backup, installed_files, keep_guard, enabled_units, timer_active):
    lines = [
        "#!/bin/bash",
        "set -euo pipefail",
        'backup=${0%/*}',
        f"fw={shlex.quote(str(DIRECTORY))}",
        'if [ -d "$backup/fw" ]; then',
        '  if [ -e "$fw" ] || [ -L "$fw" ]; then',
        "    echo 'В /opt/fw уже есть установка. Откат остановлен.' >&2",
        "    exit 1",
        "  fi",
        '  mv -T "$backup/fw" "$fw"',
        "fi",
    ]
    for path in installed_files:
        if path in (SCHEDULE_FILE, NFT_DROPIN):
            lines.append(f"mkdir -p {shlex.quote(str(path.parent))}")
        lines.append(f'cp -p "$backup/{path.name}" {shlex.quote(str(path))}')
    lines.extend([
        "systemctl daemon-reload || true",
        'if [ -s "$backup/active.nft" ]; then',
        "  {",
        '    cat "$backup/active.nft"',
    ])
    if keep_guard:
        lines.extend([
            f'    if [ -f "$backup/guard-installed" ] && nft list table inet {REINSTALL_GUARD} >/dev/null 2>&1; then',
            f"      printf '\\ndelete table inet {REINSTALL_GUARD}\\n'",
            "    fi",
        ])
    lines.extend(["  } | nft -f -", "fi"])
    if enabled_units:
        lines.append("systemctl enable " + " ".join(enabled_units))
    if timer_active:
        lines.append("systemctl start fw-update.timer")
    if "fw-watchdog.timer" in enabled_units:
        lines.append("systemctl start fw-watchdog.timer")
    lines.append("echo 'Прежняя установка восстановлена.'")
    script = backup / "restore.sh"
    script.write_text("\n".join(lines) + "\n", encoding="utf-8")
    script.chmod(0o700)
    return script


def uninstall():
    print("Будут удалены файлы установки, правила inet fw и задания автообновления.")
    if input("Удалить установку с резервной копией? Введи «да»: ").strip().casefold() != "да":
        return
    tables = installed_tables()
    keep_guard = False
    if ("inet", "fw") in tables and api_lock_rules():
        answer = input("Оставить временную защиту портов управления? Введи «да» или «нет»: ").strip().casefold()
        if answer not in {"да", "нет"}:
            return
        keep_guard = answer == "да"
    if keep_guard and ("inet", REINSTALL_GUARD) in tables:
        raise ValueError(f"таблица {REINSTALL_GUARD} уже существует")

    backup = Path(tempfile.mkdtemp(prefix=".fw-uninstall.", dir=DIRECTORY.parent))
    installed_files = [MENU_FILE, SERVICE_FILE, TIMER_FILE]
    if NFT_DROPIN.is_file():
        installed_files.append(NFT_DROPIN)
    if SCHEDULE_FILE.is_file():
        installed_files.append(SCHEDULE_FILE)
    installed_files.extend(path for path in (EARLY_SERVICE_FILE, WATCHDOG_SERVICE_FILE, WATCHDOG_TIMER_FILE) if path.is_file())
    for path in installed_files:
        shutil.copy2(path, backup / path.name)
    enabled_units = [unit for unit in ("fw-update.service", "fw-update.timer", "fw-watchdog.timer", "fw-early.service")
                     if run("systemctl", "is-enabled", "--quiet", unit)]
    timer_active = run("systemctl", "is-active", "--quiet", "fw-update.timer")
    restore = write_uninstall_restore(backup, installed_files, keep_guard, enabled_units, timer_active)
    try:
        subprocess.run(["systemctl", "disable", "--now", "fw-watchdog.timer"], check=False, capture_output=True)
        subprocess.run(["systemctl", "disable", "fw-early.service"], check=False, capture_output=True)
        # Разовые таймеры (цепочка blocklist, откат, повтор) пережили бы удаление и запустили бы уже несуществующие файлы.
        subprocess.run(["systemctl", "stop", "fw-blocklist-*.timer", "fw-rollback-*.timer", "fw-update-retry.timer",
                        SSH_SWEEP_UNIT + ".timer", SSH_NOPASS_UNIT + ".timer"],
                       check=False, capture_output=True)
        subprocess.run(["systemctl", "disable", "--now", "fw-update.timer", "fw-update.service"], check=True)
        fd = os.open(DIRECTORY, os.O_RDONLY | os.O_DIRECTORY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            transition = ""
            if ("inet", "fw") in installed_tables():
                original = command_output("nft", "-s", "list", "table", "inet", "fw")
                active = "add table inet fw\ndelete table inet fw\n" + original
                nft_batch(active, check=True)
                (backup / "active.nft").write_text(active, encoding="utf-8")
                transition = "delete table inet fw\n"
                if keep_guard:
                    rules = api_lock_rules()
                    if not rules or not original.startswith("table inet fw {"):
                        raise ValueError("не удалось извлечь правила управления")
                    guard = original.replace("table inet fw {", f"table inet {REINSTALL_GUARD} {{", 1)
                    rules = ['iifname "lo" accept', *rules]
                    transition = (
                        f"create table inet {REINSTALL_GUARD}\n" + guard
                        + f"flush chain inet {REINSTALL_GUARD} input\n"
                        + "".join(f"add rule inet {REINSTALL_GUARD} input {rule}\n" for rule in rules)
                        + transition
                    )
                nft_batch(transition, check=True)
            drop_pending_ssh_keys()
            DIRECTORY.rename(backup / "fw")
            for path in installed_files:
                path.unlink()
            remove_motd_notice()
            subprocess.run(["systemctl", "daemon-reload"], check=True)
            if transition:
                nft_batch(transition)
                if keep_guard:
                    (backup / "guard-installed").touch()
        finally:
            os.close(fd)
    except (OSError, ValueError, subprocess.CalledProcessError, KeyboardInterrupt) as error:
        print(f"Удаление прервано: {error}", flush=True)
        if not run("bash", restore):
            print(f"Ручной откат: bash {restore}")
        return
    print("Установка удалена.")
    if SSH_NOPASS_FILE.exists():
        print(f"Внимание: вход только по ключам остаётся включённым ({SSH_NOPASS_FILE}). "
              f"Чтобы вернуть вход по паролю: удалите этот файл и выполните systemctl reload ssh.")
    if (backup / "guard-installed").exists():
        print(f"Временная защита портов управления действует в {REINSTALL_GUARD}.")
    print(f"Резервная копия: {backup}\nОткат: bash {restore}")
    raise SystemExit(0)


def show_error_log():
    try:
        lines = ERROR_LOG.read_text(encoding="utf-8", errors="replace").splitlines()
    except FileNotFoundError:
        lines = []
    if not lines:
        print("Журнал ошибок пуст.")
        return
    shown = lines[-30:]
    print(f"Журнал ошибок {ERROR_LOG}: показаны последние {len(shown)} из {len(lines)}")
    print("Формат: дата время режим сообщение. Режим dry — пробный запуск, apply — применение.")
    for line in shown:
        print(f"  {line}")
    if input("Очистить журнал? Введи «да»: ").strip().casefold() != "да":
        return
    fd = os.open(DIRECTORY, os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        try:
            current = ERROR_LOG.read_text(encoding="utf-8", errors="replace").splitlines()
        except FileNotFoundError:
            current = []
        # Записи, появившиеся после показа, не стираются.
        rest = current[len(lines):] if current[:len(lines)] == lines else current
        write_text_atomic(ERROR_LOG, "".join(line + "\n" for line in rest))
    finally:
        os.close(fd)
    print("Журнал очищен.")


import hashlib

FW_VERSION = "1.11.1"
FW_REPO = "J0ll1er/Nftables-Script"
HASH_LINE = re.compile(r"^\s*sha256 fw-install\.sh:\s*([0-9a-fA-F]{64})\s*$", re.MULTILINE)
BACKUP_ROOT = Path("/root/fw-rollbacks")
VERSION_RE = re.compile(r"\d{1,6}\.\d{1,6}\.\d{1,6}", re.ASCII)
MAX_REPLY_BYTES = 20_000_000  # ответ RIPEstat про ASN
MAX_OWNER_BYTES = 1_000_000  # ответ RIPEstat про один адрес


def version_key(version):
    return tuple(int(part) for part in version.split("."))


def fetch_text(url, limit=3_000_000):
    # file:// нужен только тестам и включается переменной окружения.
    if url.startswith("file://") and os.environ.get("FW_ALLOW_FILE") == "1":
        return Path(url[7:]).read_text(encoding="utf-8")
    result = subprocess.run(
        ["curl", "-fsSL", "--proto", "=https", "--proto-redir", "=https", "--connect-timeout", "5",
         "--max-time", "30", "--max-filesize", str(limit), url], capture_output=True, check=False)
    if result.returncode:
        raise OSError(f"не скачалось: {url}")
    if len(result.stdout) > limit:
        raise OSError(f"ответ больше предела {limit} байт: {url}")
    return result.stdout.decode("utf-8-sig")


def fetch_ref(ref, path):
    base = os.environ.get("FW_TEST_BASE") if os.environ.get("FW_ALLOW_FILE") == "1" else None
    urls = ([f"{base}/{ref}/{path}"] if base else
            [f"https://raw.githubusercontent.com/{FW_REPO}/{ref}/{path}",
             f"https://cdn.jsdelivr.net/gh/{FW_REPO}@{ref}/{path}",
             f"https://fastly.jsdelivr.net/gh/{FW_REPO}@{ref}/{path}"])
    last_error = None
    for url in urls:
        try:
            return fetch_text(url)
        except OSError as error:
            last_error = error
    raise OSError(str(last_error))


def published_hash(version):
    """(хеш установщика, причина). Хеш берётся из описания релиза на api.github.com: это другой хост,
    чем у самого скрипта (raw.githubusercontent.com, jsDelivr), поэтому сбой или подмена кэша CDN
    не подделывают оба сразу. Нет хеша — (None, причина)."""
    base = os.environ.get("FW_TEST_BASE") if os.environ.get("FW_ALLOW_FILE") == "1" else None
    url = (f"{base}/releases/v{version}.json" if base
           else f"https://api.github.com/repos/{FW_REPO}/releases/tags/v{version}")
    try:
        body = json.loads(fetch_text(url, 300_000)).get("body") or ""
    except (OSError, ValueError, AttributeError, RecursionError):
        return None, "описание релиза на api.github.com не получено"
    found = {value.lower() for value in HASH_LINE.findall(str(body))}
    if len(found) > 1:
        return "conflict", "противоречивые хеши в описании релиза"
    if not found:
        return None, "в описании релиза хеш не опубликован"
    return found.pop(), ""


def parse_changelog(text):
    releases, current = [], None
    for line in text.splitlines():
        match = re.fullmatch(r"##\s+(" + VERSION_RE.pattern + r")(?:\s.*)?", line.strip())
        if match:
            current = {"version": match.group(1), "items": []}
            releases.append(current)
        elif current is not None and line.startswith("- "):
            current["items"].append(line[2:].strip())
    return sorted(releases, key=lambda release: version_key(release["version"]), reverse=True)


def load_releases():
    try:
        releases = parse_changelog(fetch_ref("main", "CHANGELOG.md"))
    except OSError:
        paint(31, "ОШИБКА — не удалось получить список версий: GitHub недоступен. Проверь сеть и повтори.")
        return None
    if not releases:
        paint(31, "ОШИБКА — список версий на GitHub пуст или в неожиданном формате.")
        return None
    return releases


def print_release(release):
    print(f"\n{release['version']}")
    for item in release["items"]:
        print(textwrap.fill(clean_text(item), width=92, initial_indent="  • ", subsequent_indent="    "))


def show_versions():
    print(f"Установлена версия: {FW_VERSION}")
    releases = load_releases()
    if releases is None:
        return
    newer = [release for release in releases if version_key(release["version"]) > version_key(FW_VERSION)]
    if not newer:
        paint(32, "У вас последняя версия.")
        print("Доступные версии: " + ", ".join(release["version"] for release in releases))
        return
    paint(33, f"Доступна новая версия: {newer[0]['version']} (новее установленной: {len(newer)})")
    for release in newer:
        print_release(release)
    print("\nОбновить скрипт: пункт 5 → 2. Правила при обновлении не меняются.")


def install_version(version):
    try:
        installer = fetch_ref("v" + version, "fw-install.sh")
    except OSError:
        paint(31, f"ОШИБКА — версия {version} не найдена на GitHub (тег v{version}). Ничего не изменено.")
        return False
    if not installer.startswith("bash <<'INSTALL_FW'\n") or f"FW_VERSION='{version}'" not in installer:
        paint(31, f"ОШИБКА — скачанный файл не похож на установщик версии {version}. Ничего не изменено.")
        return False
    expected, reason = published_hash(version)
    actual = hashlib.sha256(installer.encode("utf-8")).hexdigest()
    if expected == "conflict":
        paint(31, f"ОШИБКА — {reason}: проверить скрипт нельзя, возможна подмена. Ничего не изменено.")
        return False
    if expected is None:
        paint(33, f"Контрольная сумма версии {version} не опубликована ({reason}).")
        print(f"Скачанный файл: sha256 {actual}")
        print("Без проверки подлинность файла не подтверждена (он скачан с GitHub или зеркала jsDelivr). Сверь хеш вручную на странице релиза "
              f"https://github.com/{FW_REPO}/releases/tag/v{version}")
        if input("Установить без проверки? Введи «без проверки»: ").strip().casefold() != "без проверки":
            print("Отменено. Ничего не изменено.")
            return False
    elif actual != expected:
        paint(31, f"ОШИБКА — контрольная сумма не совпала: скачано {actual[:16]}…, в релизе {expected[:16]}…. "
                  "Скрипт могли подменить или он повреждён. Ничего не изменено.")
        return False
    else:
        paint(32, f"Контрольная сумма совпала (sha256 {actual[:16]}…).")
    directory = Path(tempfile.mkdtemp(prefix=".fw-update.", dir="/root"))
    try:
        path = directory / "fw-install.sh"
        path.write_text(installer, encoding="utf-8")
        path.chmod(0o700)
        if subprocess.run(["bash", "-n", str(path)], check=False).returncode:
            paint(31, "ОШИБКА — в скачанном установщике синтаксическая ошибка. Ничего не изменено.")
            return False
        result = subprocess.run(["bash", str(path)], stdin=subprocess.DEVNULL, cwd="/", check=False)
    finally:
        shutil.rmtree(directory, ignore_errors=True)
    if result.returncode:
        paint(31, "ОШИБКА — установщик завершился с ошибкой, причина выше. Вернуть прежнюю версию: пункт 5 → 3.")
        return False
    paint(32, f"ИТОГ: ВСЁ В ПОРЯДКЕ — скрипт {version} установлен, действующие правила не менялись. "
              "Запусти fw-menu заново.")
    return True


def update_script():
    releases = load_releases()
    if releases is None:
        return
    newer = [release for release in releases if version_key(release["version"]) > version_key(FW_VERSION)]
    if not newer:
        paint(32, f"У вас уже последняя версия ({FW_VERSION}).")
        return
    for release in newer:
        print_release(release)
    latest = newer[0]["version"]
    answer = input(f"\nОбновить скрипт {FW_VERSION} → {latest}? Правила не изменятся. Введи «да»: ")
    if answer.strip().casefold() != "да":
        return
    if install_version(latest):
        raise SystemExit(0)


def choose_number(count):
    answer = input("Номер (Enter — отмена): ").strip()
    if not answer:
        return None
    if not answer.isdigit() or not 1 <= int(answer) <= count:
        print("Нет такого номера.")
        return None
    return int(answer) - 1


def rollback_remote():
    releases = load_releases()
    if releases is None:
        return
    choices = [release for release in releases if release["version"] != FW_VERSION][:3]  # три самые новые
    if not choices:
        print("Других версий на GitHub нет.")
        return
    print(f"Установлена версия: {FW_VERSION}")
    for number, release in enumerate(choices, start=1):
        first = release["items"][0] if release["items"] else ""
        print(f"{number}. {release['version']}  {clean_text(first)[:70]}")
    index = choose_number(len(choices))
    if index is None:
        return
    version = choices[index]["version"]
    if version_key(version) < version_key("1.11.1") and refuse_gist_rollback(version):
        return
    if version_key(version) < version_key(FW_VERSION):
        print("Старая версия может не знать новых настроек (например LAN_ALLOW, CONFIRM_TIMEOUT): "
              "они останутся в настройках, но защиты не дадут.")
    answer = input(f"Установить версию {version}? Правила не изменятся. Введи «да»: ")
    if answer.strip().casefold() == "да" and install_version(version):
        raise SystemExit(0)


def backup_version(directory):
    try:
        match = re.search(r'^FW_VERSION = "(' + VERSION_RE.pattern + r')"', (directory / "fw-menu").read_text(encoding="utf-8"), re.M)
    except OSError:
        return "неизвестно"
    return match.group(1) if match else "до введения версий"


def local_backups():
    if not BACKUP_ROOT.is_dir():
        return []
    found = [path for path in BACKUP_ROOT.glob("upgrade.*")
             if (path / "update-fw.sh").is_file() and (path / "fw-menu").is_file()]
    return sorted(found, key=lambda path: path.stat().st_mtime, reverse=True)[:10]


def restore_file(source, target, mode):
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, temp = tempfile.mkstemp(prefix=".fw-rollback-", dir=target.parent)
    os.close(fd)
    try:
        shutil.copy2(source, temp)
        os.chmod(temp, mode)
        os.replace(temp, target)
    finally:
        Path(temp).unlink(missing_ok=True)


def gist_sources():
    return [value for value in entries(SOURCES) if value.startswith("gist:")]


def unsupported_gist_entries(backup):
    """Записи gist: из sources.txt, которые update-fw.sh из копии не поймёт (по регулярке самой копии)."""
    found = gist_sources()
    if not found:
        return []
    try:
        text = (backup / "update-fw.sh").read_text(encoding="utf-8", errors="replace")
        match = re.search(r"^GIST_SPEC='([^'\n]+)'", text, re.M)
        pattern = re.compile(match.group(1)) if match else None
    except (OSError, re.error):
        pattern = None
    if pattern is None:
        return found
    return [value for value in found if not pattern.search(value)]


def refuse_gist_rollback(version, found=None, what=None):
    found = gist_sources() if found is None else found
    if not found:
        return False
    what = what or f"версия {version}"
    print(f"В sources.txt есть записи gist:, а {what} их не понимает и остановит каждое обновление правил:")
    for value in found:
        print(f"  {value}")
    print("Удали их (Настроить блокировки → Удалить ручные IP, подсети, ASN или свои списки) и повтори откат.")
    return True


def rollback_local():
    backups = local_backups()
    if not backups:
        print("Локальных копий в /root/fw-rollbacks нет. Выбери версию с GitHub (пункт 5 → 3 → 2).")
        return
    print(f"Установлена версия: {FW_VERSION}")
    for number, backup in enumerate(backups, start=1):
        stamp = datetime.datetime.fromtimestamp(backup.stat().st_mtime).strftime("%d.%m.%Y %H:%M")
        try:
            build = hashlib.sha256((backup / "update-fw.sh").read_bytes()).hexdigest()[:8]
        except OSError:
            build = "—"
        print(f"{number}. {stamp}  версия {backup_version(backup)}  сборка {build}")
    index = choose_number(len(backups))
    if index is None:
        return
    backup = backups[index]
    unsupported = unsupported_gist_entries(backup)
    stamp_text = datetime.datetime.fromtimestamp(backup.stat().st_mtime).strftime("%d.%m.%Y %H:%M")
    if unsupported and refuse_gist_rollback(backup_version(backup), unsupported, f"копия от {stamp_text}"):
        return
    answer = input("Вернуть скрипты из этой копии? Правила и настройки не изменятся. Введи «да»: ")
    if answer.strip().casefold() != "да":
        return
    restore_file(backup / "update-fw.sh", UPDATER, 0o755)
    restore_file(backup / "fw-menu", MENU_FILE, 0o755)
    for name, target in (("fw-update.service", SERVICE_FILE), ("fw-update.timer", TIMER_FILE)):
        if (backup / name).is_file():
            restore_file(backup / name, target, 0o644)
    if (backup / NFT_DROPIN.name).is_file():
        restore_file(backup / NFT_DROPIN.name, NFT_DROPIN, 0o644)
    else:
        NFT_DROPIN.unlink(missing_ok=True)
    run("systemctl", "daemon-reload")
    paint(32, f"ИТОГ: ВСЁ В ПОРЯДКЕ — скрипты возвращены к версии {backup_version(backup)}, "
              "действующие правила не менялись. Запусти fw-menu заново.")
    raise SystemExit(0)


def rollback_script():
    show_menu("Откатить скрипт", (
        ("Из локальной копии на этом сервере", rollback_local),
        ("Установить версию с GitHub", rollback_remote),
    ))


MAIN_MENU_TITLE = "Файрвол IPv4 / IPv6"


def stdout_is_tty():
    return sys.stdout.isatty()


def menu_color():
    return sys.stdout.isatty() and not os.environ.get("NO_COLOR")


def tint(code, text, color):
    return f"\033[{code}m{text}\033[0m" if color else text


def menu_header_text(color=None):
    # Короткое состояние файрвола для шапки меню. Любой сбой не должен ломать меню.
    color = menu_color() if color is None else color
    codes = {"ok": "32", "warn": "33", "bad": "31", "off": "90"}
    try:
        try:
            loaded = quiet("nft", "-t", "list", "table", "inet", "fw")
        except (OSError, subprocess.SubprocessError):
            loaded = False
        rules = ("ok", "Правила работают") if loaded else ("bad", "Правила не загружены")
        result = last_result()
        last = {"ok": ("ok", "Последнее обновление: успешно"), "warn": ("warn", "Последнее обновление: есть замечания"),
                "error": ("bad", "Последнее обновление: ошибка")}.get(result, ("off", "Последнее обновление: ещё не было"))
        count = len(set(trusted_networks())) + len(trusted_names())
        trusted = ("off", f"Доверенных: {count}")
        try:
            properties = systemd_properties("fw-update.timer", "ActiveState", "NextElapseUSecRealtime")
        except (OSError, subprocess.SubprocessError):
            properties = {}
        match = re.search(r"[0-9]{4}-([0-9]{2})-([0-9]{2}) ([0-9]{2}:[0-9]{2}):[0-9]{2}", properties.get("NextElapseUSecRealtime", ""))
        if properties.get("ActiveState") == "active" and match:
            timer = ("ok", f"Следующее обновление: {match[2]}.{match[1]} в {match[3]}")
        elif properties.get("ActiveState") == "active":
            timer = ("warn", "Следующее обновление: не запланировано")
        else:
            timer = ("warn", "Таймер выключен")
    except (OSError, ValueError, subprocess.SubprocessError):
        return ""

    def cell(item):
        return f"{tint(codes[item[0]], '●', color)} {item[1]}"
    columns = shutil.get_terminal_size((100, 24)).columns
    pairs = ((rules, last), (trusted, timer))
    if columns < 72:
        return "\n".join(cell(item) for pair in pairs for item in pair)
    width = max(2 + len(left[1]) for left, _ in pairs) + 3
    return "\n".join(cell(left) + " " * (width - 2 - len(left[1])) + cell(right) for left, right in pairs)


def show_menu(title, entries, exit_label="Назад"):
    choices = {str(number): entry for number, entry in enumerate(entries, start=1)}
    while True:
        if stdout_is_tty():
            color = menu_color()
            print()
            header = menu_header_text(color) if title == MAIN_MENU_TITLE else ""
            if header:
                print_box(f"{title} · v{FW_VERSION}", header)
            else:
                print(tint("90", f"── {title} " + "─" * max(4, 54 - len(title)), color))
            print()
            for number, (label, _) in choices.items():
                print(f"  {tint('1;36', number, color)}  {label}")
            print(f"  {tint('90', '0', color)}  {tint('90', exit_label, color)}\n")
            prompt = "Выбор › "
        else:
            print(f"\n{title}")
            for number, (label, _) in choices.items():
                print(f"{number}. {label}")
            print(f"0. {exit_label}")
            prompt = "Выбор: "
        try:
            choice = input(prompt).strip()
            if choice == "0":
                return
            if choice in choices:
                label, action = choices[choice]
                if callable(action):
                    action()
                else:
                    show_menu(label, action)
        except (OSError, ValueError, subprocess.CalledProcessError) as error:
            print(f"Ошибка: {clean_text(str(error))}")


def refuse_unknown_argument():
    print(f"Неизвестный аргумент: {clean_text(' '.join(sys.argv[1:])[:60])}. Без аргументов открывается меню; для мониторинга: fw-menu --check, версия: fw-menu --version", file=sys.stderr)
    raise SystemExit(2)


def main():
    if sys.argv[1:] == ["--check"]:
        if os.geteuid() != 0:
            print("error: для --check нужен root")
            raise SystemExit(2)
        raise SystemExit(health_check())
    if sys.argv[1:] == ["--version"]:
        print(FW_VERSION)
        return
    args = sys.argv[1:]
    known_arguments = (["--ssh-password-restore"], ["--ssh-key-sweep"], ["--motd"], ["--ensure-motd"], ["--refresh-latest"],
                       ["--check-proxy"], ["--profile"], ["--suggest"])
    if args and args not in known_arguments and not (
            len(args) == 2 and args[0] == "--rollback" and re.fullmatch(r"[0-9a-f]{32}", args[1])) and not (
            len(args) == 3 and args[0] == "--allow-private"):
        refuse_unknown_argument()
    if os.geteuid() != 0:
        raise SystemExit("Запусти fw-menu от root.")
    if len(sys.argv) == 3 and sys.argv[1] == "--rollback" and re.fullmatch(r"[0-9a-f]{32}", sys.argv[2]):
        rollback_rules(sys.argv[2])
        return
    if len(sys.argv) == 4 and sys.argv[1] == "--allow-private":
        allow_private(sys.argv[2], sys.argv[3])
        return
    if sys.argv[1:] == ["--ssh-password-restore"]:
        restore_password_login(announce=False)
        return
    if sys.argv[1:] == ["--ssh-key-sweep"]:
        safe_sweep()
        return
    if sys.argv[1:] == ["--motd"]:
        motd_notice()
        return
    if sys.argv[1:] == ["--ensure-motd"]:
        ensure_motd_notice()
        return
    if sys.argv[1:] == ["--refresh-latest"]:
        refresh_latest_version()
        return
    if sys.argv[1:] == ["--check-proxy"]:
        warn_reverse_proxy()
        return
    if sys.argv[1:] == ["--profile"]:
        try:
            show_profile()
            sys.stdout.flush()
        except BrokenPipeError:
            os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        return
    if sys.argv[1:] == ["--suggest"]:
        show_suggestion()
        return
    if sys.argv[1:]:
        refuse_unknown_argument()
    safe_sweep()
    ensure_motd_notice()
    entries = (
        ("Статус и наблюдение", (
            ("Статус файрвола", boxed("Статус файрвола", show_status_short, BOX_HEADINGS)),
            ("Кто стучится", boxed("Кто стучится", show_hits, HITS_HEADINGS)),
            ("Журнал ошибок", boxed("Журнал ошибок", show_error_log)),
            ("Что ещё есть на сервере", boxed("Что ещё есть на сервере", show_server_overview)),
            ("Статус файрвола подробно", boxed("Статус файрвола подробно", show_status, BOX_HEADINGS)),
        )),
        ("Настроить доступ", (
            ("Добавить доверенные IP или подсети через пробел", add_trusted),
            ("Показать доверенные адреса", boxed("Доверенные адреса", show_trusted)),
            ("Удалить доверенные адреса", remove_trusted),
            ("Настроить порт управления и разрешённые IP", configure_api),
            ("Ограничить частоту новых SSH-подключений", configure_ssh_limit),
            ("SSH-ключ и вход по паролю", (
                ("Создать SSH-ключ для входа", create_ssh_key),
                ("Показать созданный ключ ещё раз", show_ssh_key_again),
                ("Показать ключи и состояние входа по паролю", boxed("SSH-ключи", show_ssh_keys)),
                ("Удалить ключ", remove_ssh_key),
                ("Отключить вход по паролю (только по ключу)", disable_password_login),
                ("Вернуть вход по паролю", enable_password_login),
            )),
            ("Блокировать на SSH адреса из списка blocklist.de", configure_blocklist_ssh),
        )),
        ("Настроить блокировки", (
            ("Посмотреть подсети ASN и добавить ASN в блокировку", lookup_asn),
            ("Добавить IP или подсеть в блокировку", add_blocked_address),
            ("Добавить свой список по ссылке с GitHub", add_source),
            ("Включить или выключить пресеты", manage_presets),
            ("Удалить ручные IP, подсети, ASN или свои списки", remove_manual_entries),
        )),
        ("Проверить и применить правила", (
            ("Проверить обновление без применения (--dry)", dry_run),
            ("Применить правила и включить таймер", apply_rules),
            ("Настроить расписание обновления", configure_schedule),
            ("Показать пути к файлам на VPS", boxed("Пути к файлам", show_file_paths)),
        )),
        ("Версии и обновление скрипта", (
            ("Версии и что исправлено", boxed("Версии", show_versions)),
            ("Обновить скрипт до последней версии", update_script),
            ("Откатить скрипт к другой версии", rollback_script),
        )),
        ("Отключить или удалить", (
            ("Удалить правила и автообновление", remove_rules),
            ("Удалить скрипт и настройки", uninstall),
        )),
    )
    try:
        show_menu("Файрвол IPv4 / IPv6", entries, "Выход")
    except (EOFError, KeyboardInterrupt):
        print()


if __name__ == "__main__":
    status = 0
    try:
        main()
    except SystemExit as error:
        status = error.code
    except BrokenPipeError:
        pass
    except KeyboardInterrupt:
        status = 130
    try:
        if sys.stdout is not None:
            sys.stdout.flush()
    except (OSError, ValueError):
        try:
            os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        except (OSError, ValueError, AttributeError):
            pass
    sys.exit(status)
FW_MENU_FILE

# Стартовый кэш списков сканеров: первый запуск не зависит от доступности их источников.
cat > "$stage/seed.txt" <<'FW_SEED_FILE'
### skipa_cidr.txt
# стартовый снимок, источник обновлён 2026-05-26
5.143.224.100/30
5.143.224.104/30
5.159.97.203
5.178.87.167
5.188.159.228
31.131.251.106
31.131.251.235
31.131.255.205
31.131.255.206/31
31.131.255.208/30
31.131.255.212
31.131.255.240
37.9.13.54
37.9.13.84
37.9.13.105
37.9.13.217
45.92.176.94
45.92.176.129
45.92.176.143
45.92.176.144/31
45.92.176.205
45.92.177.113
45.92.177.127
45.92.177.237
45.93.20.45
45.93.20.79
45.93.20.103
45.93.20.104
45.93.20.109
45.93.20.126
45.93.20.148
45.93.20.229
45.141.86.171
45.146.167.56
45.146.167.68
45.146.167.105
45.146.167.237
62.76.98.0/24
62.84.116.11
62.84.116.13
62.84.116.34
62.84.116.219
62.84.116.237
62.113.99.65
77.223.102.84
77.223.102.101
77.223.102.191
77.223.103.45
77.223.103.53
77.223.120.227
80.93.187.17
80.249.131.92
82.148.21.205
85.142.100.0/24
85.175.69.50
85.175.147.234
89.169.28.191
89.169.28.210
89.169.28.214
91.122.177.241
92.38.153.0/24
92.124.109.218
92.223.103.144
94.25.46.114
94.26.228.18
94.26.228.205
95.143.190.169
95.143.190.179
95.143.191.147
95.143.191.223
95.143.191.245
95.167.62.66
95.167.62.82
95.167.82.26
95.167.87.66
95.167.133.10
95.167.148.18
95.167.186.2
95.167.197.242
95.167.198.186
95.167.199.34
95.167.199.90
95.167.200.10
95.189.36.106
176.100.243.247
176.208.65.146
176.208.67.114
176.208.69.226
176.208.70.162
176.208.79.82
176.210.118.218
176.211.46.130
176.211.47.122
176.211.48.242
176.211.51.218
176.211.56.130
176.211.103.178
176.211.103.202
178.185.133.251
178.185.170.42
178.185.202.130
178.185.202.162
178.185.216.114
178.185.228.58
178.185.234.162
178.185.235.58
178.185.235.74
178.185.238.154
178.185.238.178
178.185.239.50
178.185.239.58
178.185.241.98
178.185.241.114
185.224.228.0/24
185.224.230.0/24
188.68.217.207
188.246.224.80
193.168.46.143
194.26.25.137
212.41.10.41
212.41.12.45
212.41.12.46/31
212.41.12.48
212.41.13.23
212.41.13.24/31
212.41.26.138
212.67.10.218
212.67.11.37
212.67.11.128
212.67.11.136
212.67.11.167
212.67.11.227
212.67.11.233
212.67.11.234
212.164.59.250
212.192.158.0/24
213.59.217.242
217.65.82.18
### skipa.list
# стартовый снимок, источник обновлён 2026-09-05
5.143.224.100/30
5.143.224.104/30
5.159.97.203
5.178.87.167
5.188.159.228
31.131.251.106
31.131.251.235
31.131.255.205
31.131.255.206/31
31.131.255.208/30
31.131.255.212
31.131.255.240
37.9.13.54
37.9.13.84
37.9.13.105
37.9.13.217
45.92.176.94
45.92.176.129
45.92.176.143
45.92.176.144/31
45.92.176.205
45.92.177.113
45.92.177.127
45.92.177.237
45.93.20.45
45.93.20.79
45.93.20.103
45.93.20.104
45.93.20.109
45.93.20.126
45.93.20.148
45.93.20.229
45.141.86.171
45.146.167.56
45.146.167.68
45.146.167.105
45.146.167.237
62.76.98.0/24
62.84.116.11
62.84.116.13
62.84.116.34
62.84.116.219
62.84.116.237
62.113.99.65
77.223.102.84
77.223.102.101
77.223.102.191
77.223.103.45
77.223.103.53
77.223.120.227
80.93.187.17
80.249.131.92
82.148.21.205
85.142.100.0/24
85.175.69.50
85.175.147.234
89.169.28.191
89.169.28.210
89.169.28.214
91.122.177.241
92.38.153.0/24
92.124.109.218
92.223.103.144
94.25.46.114
94.26.228.18
94.26.228.205
95.143.190.169
95.143.190.179
95.143.191.147
95.143.191.223
95.143.191.245
95.167.62.66
95.167.62.82
95.167.82.26
95.167.87.66
95.167.133.10
95.167.148.18
95.167.186.2
95.167.197.242
95.167.198.186
95.167.199.34
95.167.199.90
95.167.200.10
95.189.36.106
176.100.243.247
176.208.65.146
176.208.67.114
176.208.69.226
176.208.70.162
176.208.79.82
176.210.118.218
176.211.46.130
176.211.47.122
176.211.48.242
176.211.51.218
176.211.56.130
176.211.103.178
176.211.103.202
178.185.133.251
178.185.170.42
178.185.202.130
178.185.202.162
178.185.216.114
178.185.228.58
178.185.234.162
178.185.235.58
178.185.235.74
178.185.238.154
178.185.238.178
178.185.239.50
178.185.239.58
178.185.241.98
178.185.241.114
185.224.228.0/24
185.224.230.0/24
188.68.217.207
188.246.224.80
193.168.46.143
194.26.25.137
212.41.10.41
212.41.12.45
212.41.12.46/31
212.41.12.48
212.41.13.23
212.41.13.24/31
212.41.26.138
212.67.10.218
212.67.11.37
212.67.11.128
212.67.11.136
212.67.11.167
212.67.11.227
212.67.11.233
212.67.11.234
212.164.59.250
212.192.158.0/24
213.59.217.242
217.65.82.18
### antiscanner.list
# стартовый снимок, источник обновлён 2026-09-05
5.143.224.100/30
5.143.224.104/30
5.159.97.203
5.178.87.167
5.188.159.228
31.131.251.106
31.131.251.235
31.131.255.205
31.131.255.206/31
31.131.255.208/30
31.131.255.212
31.131.255.240
37.9.13.54
37.9.13.84
37.9.13.105
37.9.13.217
45.92.176.94
45.92.176.129
45.92.176.143
45.92.176.144/31
45.92.176.205
45.92.177.113
45.92.177.127
45.92.177.237
45.93.20.45
45.93.20.79
45.93.20.103
45.93.20.104
45.93.20.109
45.93.20.126
45.93.20.148
45.93.20.229
45.141.86.171
45.146.167.56
45.146.167.68
45.146.167.105
45.146.167.237
62.76.98.0/24
62.84.116.11
62.84.116.13
62.84.116.34
62.84.116.219
62.84.116.237
62.113.99.65
77.223.102.84
77.223.102.101
77.223.102.191
77.223.103.45
77.223.103.53
77.223.120.227
80.93.187.17
80.249.131.92
82.148.21.205
85.142.100.0/24
85.175.69.50
85.175.147.234
89.169.28.191
89.169.28.210
89.169.28.214
91.122.177.241
92.38.153.0/24
92.124.109.218
92.223.103.144
94.25.46.114
94.26.228.18
94.26.228.205
95.143.190.169
95.143.190.179
95.143.191.147
95.143.191.223
95.143.191.245
95.167.62.66
95.167.62.82
95.167.82.26
95.167.87.66
95.167.133.10
95.167.148.18
95.167.186.2
95.167.197.242
95.167.198.186
95.167.199.34
95.167.199.90
95.167.200.10
95.189.36.106
176.100.243.247
176.208.65.146
176.208.67.114
176.208.69.226
176.208.70.162
176.208.79.82
176.210.118.218
176.211.46.130
176.211.47.122
176.211.48.242
176.211.51.218
176.211.56.130
176.211.103.178
176.211.103.202
178.185.133.251
178.185.170.42
178.185.202.130
178.185.202.162
178.185.216.114
178.185.228.58
178.185.234.162
178.185.235.58
178.185.235.74
178.185.238.154
178.185.238.178
178.185.239.50
178.185.239.58
178.185.241.98
178.185.241.114
185.224.228.0/22
188.68.217.207
188.246.224.80
193.168.46.143
194.26.25.137
194.67.63.200/30
195.209.120.0/22
212.41.10.41
212.41.12.45
212.41.12.46/31
212.41.12.48
212.41.13.23
212.41.13.24/31
212.41.26.138
212.67.10.218
212.67.11.37
212.67.11.128
212.67.11.136
212.67.11.167
212.67.11.227
212.67.11.233
212.67.11.234
212.164.59.250
212.192.156.0/22
213.59.217.242
217.65.82.18
2a0c:a9c7:156::/47
2a0c:a9c7:158::/48
### censys_v4.txt
# стартовый снимок, источник обновлён 2026-11-11
66.132.148.0/24
66.132.153.0/24
66.132.159.0/24
66.132.172.0/24
66.132.186.0/24
66.132.195.0/24
66.132.198.0/24
66.132.224.0/24
66.132.228.0/24
162.142.125.0/24
167.94.138.0/24
167.94.145.0/24
167.94.146.0/24
167.248.133.0/24
199.45.154.0/23
206.168.32.0/22
### shodan_v4.txt
# стартовый снимок, источник обновлён 2026-11-11
2.59.22.234
64.225.74.178
64.226.86.7
64.227.90.185
66.240.192.138
66.240.205.34
66.240.219.133
66.240.219.146
66.240.236.119
71.6.135.131
71.6.146.130
71.6.146.185
71.6.146.186
71.6.147.198
71.6.147.254
71.6.158.166
71.6.165.200
71.6.167.142
71.6.199.23
80.82.77.33
80.82.77.139
85.25.43.94
85.25.103.50
86.54.31.32/28
89.248.167.131
89.248.172.16
93.120.27.62
93.174.95.106
94.102.49.190
94.102.49.193
134.209.95.237
137.184.13.100
137.184.95.216
137.184.112.103
137.184.112.192
137.184.190.194
137.184.190.205
137.184.190.246
139.59.170.85
143.110.239.2
143.198.68.20
143.198.225.197
143.198.238.87
147.182.202.179
147.182.225.86
147.182.240.244/31
147.182.240.247
147.182.241.81
147.182.247.10
157.245.222.108
159.89.124.112
164.92.106.15
164.92.114.247
165.227.55.4
165.227.62.247
165.227.110.45
165.227.172.206
165.227.188.42
178.128.32.203
185.142.236.34/31
185.142.236.36
185.142.236.38
185.142.236.40/31
185.142.236.43
185.142.239.16
185.165.190.17
185.165.190.34
185.165.191.26/31
188.138.9.50
195.144.21.56
198.20.69.74
198.20.69.98
198.20.70.114
198.20.99.130
207.90.244.0/24
216.117.2.176/28
### paloaltonetworks_v4.txt
# стартовый снимок, источник обновлён 2026-11-11
35.203.210.0/23
144.86.173.0/24
147.185.132.0/22
162.216.148.0/22
172.105.147.0/24
198.235.24.0/24
205.210.31.0/24
216.25.88.0/21
### shadowserver_v4.txt
# стартовый снимок, источник обновлён 2026-11-11
64.62.156.0/24
64.62.195.152/29
64.62.197.0/24
65.49.1.0/24
65.49.20.64/26
74.82.47.0/26
184.105.139.64/26
184.105.247.192/26
199.165.159.0/24
216.218.206.64/26
### driftnet_v4.txt
# стартовый снимок, источник обновлён 2026-11-11
45.55.151.3
45.55.153.86
45.55.158.168
45.55.185.224
45.55.186.92
64.227.99.138
64.227.108.146
64.227.109.89
64.227.110.161
87.236.176.0/24
107.170.65.169
128.199.8.140
157.245.243.118
157.245.245.246
159.65.216.50
159.65.219.252
162.243.114.171
162.243.116.182
162.243.208.127
167.99.234.119
185.247.137.0/24
192.241.179.235
193.163.125.0/24
195.96.139.0/24
### onyphe_v4.txt
# стартовый снимок, источник обновлён 2026-11-11
15.204.109.96/31
15.204.109.103
15.204.109.224
51.254.49.96/28
91.196.152.0/24
91.230.168.0/24
91.231.89.0/24
94.231.206.0/24
195.184.76.0/24
### zoomeye_v4.txt
# стартовый снимок, источник обновлён 2026-11-11
36.156.22.4
148.153.56.170
148.153.56.174
148.153.188.246
148.153.188.254
148.153.189.62
150.107.36.236
150.107.38.251
152.32.142.86
154.197.56.163
165.154.23.177
165.154.163.10
222.186.13.130
### leakix_v4.txt
# стартовый снимок, источник обновлён 2026-11-11
23.239.4.252
23.239.21.238
46.101.1.225
46.101.111.185
64.23.159.209
64.23.218.208
64.225.75.246
64.226.65.160
64.226.78.121
64.227.32.66
64.227.70.2
68.183.9.16
68.183.180.73
96.126.110.54
104.237.130.38
128.199.182.55
128.199.182.77
128.199.182.152
134.122.28.88
134.209.25.199
138.68.82.23
138.68.86.32
138.68.144.227
138.197.191.87
139.59.132.8
139.59.136.184
139.59.143.102
139.59.231.238
139.162.96.14
139.162.96.81
139.162.141.82
139.162.155.225
142.93.0.66
142.93.129.190
142.93.143.8
143.110.213.72
143.110.217.244
143.244.168.161
146.190.63.48
146.190.63.248
146.190.103.103
146.190.242.161
147.182.149.75
147.182.200.94
157.230.19.140
157.245.36.108
157.245.105.107
157.245.113.227
157.245.204.205
159.65.18.197
159.65.144.72
159.89.12.166
159.89.127.165
159.89.174.87
159.203.96.42
159.223.132.86
164.90.208.56
164.90.228.79
164.92.107.174
164.92.244.132
165.22.34.189
165.22.235.3
165.227.39.235
165.227.84.14
165.227.173.41
167.71.81.114
167.71.175.236
167.99.181.249
167.99.182.39
167.99.210.137
167.172.158.128
167.172.232.142
172.105.16.34
172.105.16.40
172.105.16.105
172.105.16.117
172.105.16.131
172.105.158.219
178.128.207.138
188.166.108.93
192.46.211.230
206.81.12.187
206.81.24.74
206.81.24.227
206.189.2.13
206.189.19.19
206.189.95.232
206.189.225.181
206.189.233.36
207.154.197.113
207.154.212.47
209.38.208.202
209.38.248.17
209.97.180.8
### rapid7_v4.txt
# стартовый снимок, источник обновлён 2026-11-11
5.63.151.96/27
45.79.190.10
66.175.212.77
66.228.41.127
71.6.233.0/24
88.202.190.128/27
109.123.117.224/27
146.185.25.160/27
173.255.225.139
### fofa_v4.txt
# стартовый снимок, источник обновлён 2026-11-11
23.91.97.220
36.255.220.245
36.255.223.21
36.255.223.98
36.255.223.187
37.8.99.117
45.142.154.12/30
45.142.154.16/29
45.142.154.24
45.142.154.29
45.142.154.30/31
45.142.154.32/28
45.142.154.49
45.142.154.51
45.142.154.52/31
45.142.154.54
45.142.154.57
45.142.154.58/31
45.142.154.88/29
45.142.154.96/31
45.142.154.100/30
45.142.154.104/29
45.142.154.112/30
45.142.154.116
45.249.245.55
45.249.245.173
45.249.246.82
45.249.247.109
101.36.106.75
101.36.106.109
101.36.107.46
101.36.108.178
101.36.108.184
101.36.108.202
101.36.108.248
101.36.109.22
101.36.109.144
101.36.110.31
101.36.110.162
101.36.111.38
101.36.111.179
101.36.112.24
101.36.116.230
101.36.117.199
101.36.119.69
101.36.119.242
101.36.122.18
101.36.125.183
101.36.125.211
101.36.127.131
103.72.147.96
103.72.147.224
103.210.21.36
103.218.240.172
103.218.241.58
103.218.241.179
103.218.241.245
103.218.242.181
103.218.243.246
106.75.2.51
106.75.2.130
106.75.2.237
106.75.3.6
106.75.3.148
106.75.5.16
106.75.5.38
106.75.5.79
106.75.5.165
106.75.6.180
106.75.7.31
106.75.7.49
106.75.8.46
106.75.8.69
106.75.8.124
106.75.8.214
106.75.8.241
106.75.9.9
106.75.9.25
106.75.9.73
106.75.9.75
106.75.9.106
106.75.9.126
106.75.9.195
106.75.9.232
106.75.9.241
106.75.9.251
106.75.10.60
106.75.10.97
106.75.11.5
106.75.11.34
106.75.11.100/31
106.75.11.183
106.75.12.4
106.75.12.68
106.75.12.106
106.75.12.228
106.75.12.239
106.75.12.244
106.75.13.37
106.75.13.39
106.75.13.48
106.75.13.75
106.75.13.117
106.75.13.142
106.75.13.144
106.75.13.182
106.75.13.225
106.75.14.37
106.75.14.65
106.75.15.7
106.75.15.156
106.75.15.181
106.75.15.222
106.75.16.92
106.75.16.170
106.75.16.191
106.75.17.238
106.75.18.165
106.75.18.206
106.75.21.34
106.75.21.80
106.75.24.61
106.75.24.87
106.75.24.130
106.75.24.225
106.75.28.137
106.75.28.215
106.75.30.116
106.75.31.42
106.75.37.247
106.75.47.235
106.75.73.94
106.75.75.129
106.75.81.24
106.75.84.37
106.75.84.210
106.75.86.6
106.75.86.15
106.75.86.99
106.75.86.187
106.75.86.208
106.75.87.18
106.75.87.37
106.75.87.38
106.75.87.48
106.75.87.58
106.75.87.156
106.75.87.177
106.75.88.65
106.75.94.54
106.75.94.64
106.75.98.12
106.75.98.33
106.75.129.130
106.75.134.199
106.75.185.40
106.75.186.74
117.50.12.254
118.18.141.205
118.18.151.27
118.26.36.200
118.26.38.29
118.26.38.132
118.145.146.205
118.145.156.187
118.193.33.104
118.193.33.244
118.193.33.249
118.193.34.43
118.193.35.29
118.193.36.220
118.193.37.207
118.193.38.163
118.193.38.178
118.193.39.45
118.193.39.146
118.193.39.149
118.193.40.131
118.193.44.104
118.193.44.203
118.193.45.103
118.193.45.220
118.193.45.222
118.193.45.234
118.193.46.233
118.193.46.245
123.58.209.39
123.58.209.123
123.58.209.194
123.58.209.243
123.58.210.134
123.58.210.227
123.58.212.136
123.58.212.238
123.58.213.22
123.58.213.211
123.58.215.74
123.58.217.155
123.58.219.26
123.58.219.82
123.58.219.98
123.58.219.233
123.63.208.151
123.63.209.115
128.1.131.97
128.1.132.17
128.1.132.84
128.1.132.111
128.1.132.136
128.14.112.1
128.102.102.1
152.32.129.46
152.32.129.77
152.32.129.110
152.32.131.10
152.32.131.53
152.32.131.104
152.32.132.189
152.32.132.230
152.32.133.16
152.32.133.102
152.32.133.174
152.32.133.191
152.32.133.206
152.32.134.45
152.32.134.182
152.32.135.151
152.32.168.24
152.32.169.42
152.32.170.42
152.32.170.240
152.32.172.191
152.32.172.234
152.32.173.103
152.32.185.36
152.32.185.164
152.32.188.12
152.32.188.174
152.32.188.242
152.32.189.134
152.32.189.137
152.32.189.202
152.32.190.31
152.32.190.84
152.32.190.153
152.32.191.47
152.32.192.230
152.32.202.110
152.32.209.108
152.32.209.123
152.32.211.139
152.32.211.153
152.32.213.13
152.32.213.85
152.32.213.95
152.32.213.113
152.32.213.168
152.32.216.8
152.32.216.70
152.32.216.159
152.32.226.138
152.32.226.203
152.32.235.85
152.32.240.77
152.32.240.95
152.32.248.240
152.32.251.11
152.32.251.174
152.32.252.133
152.32.252.154
152.32.253.25
152.32.253.121
152.32.253.122
152.32.253.137
152.32.254.132
152.32.255.169
152.33.61.233
152.197.214.0
152.198.180.15
152.198.180.41
152.198.181.127
152.198.242.233
154.39.47.206
154.39.47.248
154.81.14.4
154.81.14.93
154.81.15.190
154.81.15.232
154.81.239.52
154.85.60.72
156.225.1.12/31
156.225.1.15
156.225.1.16/31
156.225.1.18
156.225.1.29
156.225.1.30/31
156.225.1.32/28
156.225.1.88/29
156.225.1.96/31
156.225.1.100/30
156.225.1.104/29
156.225.1.112/30
156.225.1.116
156.232.52.144
156.232.94.17
156.232.94.39
156.232.94.54
156.232.94.58
156.232.94.72
156.232.94.80
165.111.88.17
165.154.0.193
165.154.36.91
165.154.139.238
165.154.139.243
165.154.157.30
165.154.157.35
165.154.202.146
165.154.206.35
### quake_v4.txt
# стартовый снимок, источник обновлён 2026-11-11
1.192.192.4
1.192.192.6
1.192.192.8
1.192.195.5
1.192.195.8
1.192.195.11
8.208.28.94
8.209.105.161
8.209.106.138
8.209.109.170
8.211.1.129
8.211.134.233
8.211.136.192
8.213.148.33
8.213.219.1
8.213.229.59
8.215.42.96
8.219.74.101
8.220.141.121
27.115.124.2/31
27.115.124.4/31
27.115.124.33
27.115.124.34
27.115.124.40/31
27.115.124.48/31
27.115.124.66/31
27.115.124.68/31
27.115.124.96/31
27.115.124.104
27.115.124.112
43.224.66.142
43.224.66.166
43.224.66.247
45.40.57.23
45.40.57.172
45.43.37.143
45.43.57.144
45.43.60.128
45.43.60.133
45.43.60.185
45.43.60.234
45.43.61.244
45.43.62.77
45.43.63.38
45.43.63.68
45.43.63.181
45.43.63.219
45.249.244.136
45.249.245.54
45.249.246.196
45.255.124.115
45.255.124.132
45.255.124.188
45.255.125.15
45.255.125.203
47.74.12.201
47.81.209.145
47.81.210.51
47.84.189.10
47.88.48.126
47.88.61.66
47.91.105.144
47.91.121.71
47.104.195.99
47.236.177.99
47.239.84.17
47.245.4.222
47.250.179.36
47.250.187.114
47.250.187.232
47.253.5.161
47.253.34.98
47.253.47.30
47.253.47.101
47.253.54.248
47.254.177.197
61.29.249.66
61.29.249.133
80.238.200.108
101.36.97.70
101.36.97.80
101.36.97.187
101.36.98.165
101.36.102.26
101.36.105.50
101.36.105.94
101.36.106.78
101.36.107.65
101.36.107.243
101.36.110.201
101.36.114.124
101.36.114.150
101.36.114.198
101.36.114.209
101.36.114.222
101.36.114.252
101.36.115.241
101.36.116.45
101.36.117.15
101.36.118.248
101.36.121.22
101.36.122.183
101.91.110.4
101.91.110.144
101.198.0.150/31
101.198.0.152
101.198.0.155
101.198.0.156/31
101.198.0.171
101.198.0.180/31
101.198.0.182
101.198.0.184
101.198.0.187
101.198.0.188/31
101.199.254.198/31
101.199.254.200/29
101.199.254.208/31
101.199.254.230/31
101.199.254.232/29
101.199.254.242/31
103.149.26.230
103.211.194.172
103.211.194.214
104.218.164.117
104.218.164.192
104.218.165.188
106.63.26.6/31
106.63.26.8
106.63.26.20
106.63.26.28/31
106.63.26.131
106.63.26.139
106.63.26.140/31
106.63.26.148
106.63.26.155
106.63.26.156/31
107.150.96.65
107.150.101.57
107.150.102.162
107.150.103.88
107.150.103.155
107.150.104.176
107.150.105.104
107.150.106.156
107.150.109.55
107.150.110.13
107.150.111.167
107.150.111.203
107.150.111.212
107.150.112.48
107.150.117.121
107.150.117.187
107.150.117.219
107.155.48.6
110.238.79.180
118.26.37.105
118.26.38.251
118.26.104.19
118.26.104.78
118.26.104.93
118.26.105.52
118.26.105.116
118.26.105.144
118.26.109.7
118.26.109.224
118.26.111.94
118.190.149.150
118.193.32.88
118.193.32.92
118.193.32.119
118.193.35.202
118.193.36.56
118.193.40.191
118.193.47.114
118.193.47.212
118.193.47.223
118.193.56.149
118.193.56.171
118.193.56.184
118.193.56.197
118.193.58.20
118.193.58.125
118.193.58.180
118.193.58.187
118.193.59.10
118.193.59.41
118.193.59.151
118.193.59.194
118.193.59.227
118.193.61.179
118.193.63.139
118.193.64.186
118.193.64.188
118.193.65.209
118.193.68.42
118.193.68.144
118.193.68.150
118.193.68.247
118.193.69.67
118.193.69.146
118.193.69.177
118.193.72.187
118.193.73.8
118.194.228.167
118.194.228.239
118.194.229.98
118.194.230.202
118.194.231.130
118.194.231.192
118.194.231.231
118.194.233.182
118.194.233.185
118.194.233.253
118.194.234.14
118.194.234.29
118.194.236.118
118.194.236.126
118.194.236.134
118.194.236.137
118.194.236.142
118.194.236.219
118.194.238.196
118.194.248.4
118.194.248.105
118.194.248.142
118.194.249.8
118.194.249.72
118.194.249.254
118.194.250.2
118.194.250.31
118.194.251.141
118.194.251.246
123.6.49.4
123.6.49.6
123.6.49.9
123.6.49.10
123.6.49.14/31
123.6.49.17
123.6.49.36
123.6.49.38
123.6.49.41
123.6.49.42
123.6.49.46
123.6.49.49
123.58.192.104
123.58.192.229
123.58.193.194
123.58.196.28
123.58.196.49
123.58.200.21
123.58.200.120
123.58.200.147
123.58.203.63
123.58.203.190
123.58.203.243
123.58.205.100
123.58.207.127
123.58.207.151
123.58.207.155
123.58.209.112
123.58.210.106
128.1.32.99
128.1.32.118
128.1.33.49
128.1.33.94
128.1.38.37
128.1.39.77
128.1.43.38
128.1.43.230
128.1.43.245
128.1.46.183
128.1.47.89
128.1.48.211
128.1.49.131
128.1.49.161
128.1.79.52
128.14.225.253
128.14.226.125
128.14.226.191
128.14.227.37
128.14.227.52
128.14.227.209
128.14.229.76
128.14.231.72
128.14.231.139
128.14.231.154
128.14.232.117
128.14.232.219
128.14.232.254
128.14.233.156
128.14.233.253
128.14.236.30
128.14.236.41
128.14.236.128
128.14.236.224
128.14.237.9
128.14.237.43
128.14.237.120
128.14.237.130
128.14.239.38/31
128.14.239.217
128.14.239.248
134.168.246.4
134.168.246.33
134.168.246.57
134.168.246.92
134.168.246.130
134.168.249.22
134.168.249.100
134.168.249.185
150.107.38.5
150.107.38.40
152.32.128.149
152.32.128.169
152.32.128.204
152.32.130.155
152.32.131.245
152.32.134.156
152.32.135.48
152.32.135.214
152.32.138.187
152.32.138.227
152.32.138.230
152.32.139.9
152.32.139.76
152.32.139.96
152.32.139.190
152.32.140.12
152.32.140.198
152.32.141.2
152.32.141.154
152.32.141.202
152.32.142.75
152.32.142.138
152.32.142.165
152.32.144.111
152.32.145.49
152.32.146.202
152.32.146.235
152.32.147.81
152.32.149.19
152.32.149.47
152.32.149.117
152.32.149.118
152.32.149.178
152.32.149.206
152.32.149.246
152.32.150.7
152.32.150.29
152.32.150.215
152.32.151.39
152.32.151.180
152.32.153.17
152.32.153.53
152.32.153.67
152.32.153.75
152.32.153.148
152.32.153.228
152.32.153.245
152.32.154.106
152.32.156.50
152.32.156.95
152.32.156.117
152.32.156.136/31
152.32.156.158
152.32.157.92
152.32.158.69
152.32.158.74
152.32.158.96
152.32.158.98
152.32.158.219
152.32.159.65
152.32.159.79
152.32.159.97
152.32.159.177
152.32.159.180
152.32.159.203
152.32.159.212
152.32.160.252
152.32.162.60
152.32.162.142
152.32.164.18
152.32.164.115
152.32.164.139
152.32.165.32
152.32.165.241
152.32.169.155
152.32.171.73
152.32.174.186
152.32.176.68
152.32.177.169
152.32.178.47
152.32.180.86
152.32.180.98
152.32.180.138
152.32.181.108
152.32.181.210
152.32.182.76
152.32.183.13
152.32.183.22
152.32.183.209
152.32.185.141
152.32.191.98
152.32.197.12
152.32.197.121
152.32.197.159
152.32.197.166
152.32.198.93
152.32.198.168
152.32.198.210
152.32.199.20
152.32.199.33
152.32.199.73
152.32.199.112
152.32.200.22
152.32.200.117
152.32.200.213
152.32.201.80
152.32.201.119
152.32.201.191
152.32.201.217
152.32.201.247
152.32.202.38
152.32.202.56
152.32.202.95
152.32.202.151
152.32.202.244
152.32.202.250
152.32.204.21
152.32.205.184
152.32.205.225
152.32.206.35
152.32.206.49
152.32.206.51
152.32.206.64
152.32.206.107
152.32.206.181
152.32.206.187
152.32.206.246/31
152.32.207.21
152.32.207.42
152.32.207.88
152.32.207.150
152.32.207.197
152.32.207.234
152.32.208.9
152.32.208.27
152.32.208.73
152.32.208.106
152.32.208.116
152.32.208.124
152.32.212.224
152.32.215.224
152.32.215.226
152.32.216.28
152.32.217.126
152.32.217.163
152.32.217.164
152.32.218.201
152.32.219.77
152.32.219.102
152.32.223.215
152.32.226.102
152.32.227.23
152.32.227.68
152.32.227.252
152.32.228.20
152.32.229.188
152.32.230.94
152.32.233.95
152.32.233.100
152.32.234.97
152.32.235.78
152.32.235.90
152.32.235.96
152.32.235.107
152.32.235.206
152.32.236.116
152.32.236.171
152.32.238.83
152.32.238.132
152.32.238.156
152.32.243.39
152.32.243.98
152.32.243.195
152.32.243.245
152.32.245.44
152.32.245.93
152.32.245.170
152.32.245.196
152.32.249.95
152.32.250.21
152.32.250.36
152.32.251.44
152.32.252.94
152.32.255.94
154.197.56.126
154.197.57.94
156.59.37.117
156.229.16.142
156.229.16.165
156.229.21.54
156.232.100.95
165.154.10.165
165.154.10.175
165.154.10.188
165.154.10.250
165.154.11.52
165.154.11.121
165.154.11.140
165.154.11.149
165.154.11.170
165.154.11.172
165.154.11.210
165.154.12.9
165.154.12.38
165.154.12.82
165.154.12.127
165.154.12.139
165.154.18.108
165.154.18.110
165.154.18.124/31
165.154.29.93
165.154.29.144
165.154.29.173
165.154.32.235
165.154.33.72
165.154.33.91
165.154.36.107
165.154.36.108
165.154.36.113
165.154.36.177
165.154.36.243
165.154.36.245
165.154.48.24
165.154.48.133
165.154.48.160
165.154.48.206
165.154.49.137
165.154.50.219
165.154.50.248
165.154.51.134
165.154.51.243
165.154.54.189
165.154.58.108
165.154.58.251
165.154.59.90
165.154.59.118
165.154.59.168
165.154.100.42
165.154.100.56
165.154.100.58
165.154.100.252
165.154.104.88
165.154.104.103
165.154.104.235
165.154.118.33
165.154.118.43
165.154.118.166
165.154.118.215
165.154.119.20
165.154.119.158
165.154.119.217
165.154.120.2
165.154.120.29
165.154.120.30
165.154.120.226
165.154.121.5
165.154.121.7
165.154.128.17
165.154.128.199
165.154.129.130
165.154.129.188
165.154.132.96
165.154.133.163
165.154.134.152
165.154.134.203
165.154.136.218
165.154.138.33
165.154.138.34
165.154.138.57
165.154.138.79
165.154.138.85
165.154.138.107
165.154.138.123
165.154.138.151
165.154.138.165
165.154.150.65
165.154.151.176
165.154.151.207
165.154.162.102
165.154.162.193
165.154.163.199
165.154.164.21
165.154.164.24
165.154.164.37
165.154.164.57
165.154.164.79
165.154.164.92
165.154.164.112
165.154.164.114
165.154.164.142
165.154.172.87
165.154.172.108
165.154.174.108
165.154.174.206
165.154.179.62
165.154.179.204
165.154.182.72
165.154.182.154
165.154.182.179
165.154.182.187
165.154.182.207
165.154.182.219
165.154.182.221
165.154.187.159
165.154.194.209
165.154.218.158
165.154.221.151
165.154.221.175
169.197.113.175
176.52.132.137
180.163.220.41
180.163.220.42/31
180.163.220.45
180.163.220.46/31
180.163.220.50/31
180.163.220.52
180.163.220.60/31
180.163.220.62
180.163.220.95
180.163.220.96/31
180.163.220.99
180.163.220.100/31
180.163.220.110/31
180.163.220.112
180.163.220.124/31
180.163.220.126
203.123.86.68
213.250.140.76
213.250.149.174
### asn_AS61280.cache
# стартовый снимок, источник обновлён 2026-11-11
185.224.228.0/24
185.224.230.0/23
195.209.122.0/23
212.192.156.0/22
2a0c:a9c7:156::/47
2a0c:a9c7:158::/48
### asn_AS196641.cache
# стартовый снимок, источник обновлён 2026-11-11
194.165.22.0/23
### asn_AS213853.cache
# стартовый снимок, источник обновлён 2026-11-11
62.76.98.0/24
### asn_AS51932.cache
# стартовый снимок, источник обновлён 2026-11-11
91.221.140.0/23
### asn_AS34500.cache
# стартовый снимок, источник обновлён 2026-11-11
80.73.16.0/20
FW_SEED_FILE

cat > "$stage/fw-update.service" <<'FW_SERVICE_FILE'
[Unit]
Description=Update inet fw geo and scanner lists
Wants=network-online.target
After=network-online.target nftables.service

[Service]
Type=oneshot
ExecStartPre=-/bin/sh -ec '/usr/sbin/nft list table inet fw >/dev/null 2>&1 || { [ ! -s /opt/fw/fw.nft ] || /usr/sbin/nft -f /opt/fw/fw.nft; }'
TimeoutStartSec=30min
ExecStart=/opt/fw/update-fw.sh

[Install]
WantedBy=multi-user.target
FW_SERVICE_FILE

cat > "$stage/nftables-restore.conf" <<'FW_NFT_RESTORE_FILE'
[Service]
ExecStartPost=-/bin/sh -c 'for state in /opt/fw/.rollback-*; do [ -d "$$state" ] || continue; case "$${state##*/.rollback-}" in *[!0-9a-f]*) continue;; ????????????????????????????????) ;; *) continue;; esac; echo "WARN: найдено неподтверждённое применение, откатываю" >&2; /usr/local/sbin/fw-menu --rollback "$${state##*/.rollback-}" || exit 1; done; [ ! -s /opt/fw/fw.nft ] || { /usr/sbin/nft -c -f /opt/fw/fw.nft && /usr/sbin/nft -f /opt/fw/fw.nft; }'
ExecReload=-/bin/sh -c '[ ! -s /opt/fw/fw.nft ] || { /usr/sbin/nft -c -f /opt/fw/fw.nft && /usr/sbin/nft -f /opt/fw/fw.nft; }'
FW_NFT_RESTORE_FILE
systemd_version=$(systemctl --version | awk 'NR == 1 { print $2 }')
if [[ $systemd_version =~ ^[0-9]+$ ]] && [ "$systemd_version" -ge 259 ]; then
  sed -i 's/^ExecReload=/ExecReloadPost=/' "$stage/nftables-restore.conf"
fi

cat > "$stage/fw-update.timer" <<'FW_TIMER_FILE'
[Unit]
Description=Daily inet fw list update

[Timer]
OnCalendar=*-*-* 05:17:00
RandomizedDelaySec=900
Persistent=true

[Install]
WantedBy=timers.target
FW_TIMER_FILE

# Ранняя загрузка правил (находка 8): до сети, чтобы не было окна без файрвола, пока ждём network-online.
cat > "$stage/fw-early.service" <<'FW_EARLY_SERVICE_FILE'
[Unit]
Description=Load inet fw rules before the network comes up
DefaultDependencies=no
Before=network-pre.target
Wants=network-pre.target
After=local-fs.target

[Service]
Type=oneshot
RemainAfterExit=yes
# У oneshot по умолчанию таймаута нет: при зависании загрузка сети ждала бы вечно. Через 3 минуты служба снимается, система грузится дальше.
TimeoutStartSec=180
# Пропускает загрузку, если автообновление выключено вручную, нет снимка или правила уже загружены.
# При незавершённом применении грузит прошлый подтверждённый снимок (новый лежит отдельно до подтверждения).
# Битый снимок не загружается и загрузку системы не ломает.
ExecStart=-/bin/sh -c 'systemctl is-enabled --quiet fw-update.timer || exit 0; [ -s /opt/fw/fw.nft ] || exit 0; /usr/sbin/nft list chain inet fw input >/dev/null 2>&1 && exit 0; for s in /opt/fw/.rollback-*; do [ -d "$$s" ] || continue; case "$${s##*/.rollback-}" in *[!0-9a-f]*) continue;; ????????????????????????????????) echo "fw-early: идёт неподтверждённое применение правил, грузится прошлый подтверждённый снимок" >&2;; esac; done; /usr/sbin/nft -c -f /opt/fw/fw.nft && /usr/sbin/nft -f /opt/fw/fw.nft && { grep -q -- --blocklist-cache /opt/fw/update-fw.sh 2>/dev/null && /opt/fw/update-fw.sh --blocklist-cache; true; } || echo "fw-early: правила не загружены (fw.nft не прошёл проверку или не применился), их загрузит обновление" >&2'

[Install]
WantedBy=multi-user.target
FW_EARLY_SERVICE_FILE

cat > "$stage/fw-watchdog.service" <<'FW_WATCHDOG_SERVICE_FILE'
[Unit]
Description=Check inet fw rules are loaded and restore them if removed

[Service]
Type=oneshot
Nice=10
# Запускает режим сторожа, только если установленный update-fw.sh его знает: после отката скриптов на старую версию
# неизвестный аргумент превратил бы запуск в полное обновление.
ExecStart=/bin/sh -c "grep -q -- '--watchdog' /opt/fw/update-fw.sh || exit 0; exec /opt/fw/update-fw.sh --watchdog"
FW_WATCHDOG_SERVICE_FILE

cat > "$stage/fw-watchdog.timer" <<'FW_WATCHDOG_TIMER_FILE'
[Unit]
Description=Every 5 minutes check inet fw rules are in place

[Timer]
OnBootSec=3min
OnUnitActiveSec=5min
AccuracySec=30s

[Install]
WantedBy=timers.target
FW_WATCHDOG_TIMER_FILE

if ! printf '%s  %s\n%s  %s\n%s  %s\n' \
    '983eff8720677086b55ab02b62f654c0d7e6619393321669a5f8cda5d78b8718' "$stage/update-fw.sh" \
    '7c074fe5ff4de3d5b8d09f568e8edae80e0e990f4c1b9d6f8d548e1fb1f8a553' "$stage/fw-menu" \
    '05111a5a7d9680df7bde7b7f24bfaa530a012b6d965e62a477e93fe5f6b3e521' "$stage/seed.txt" | sha256sum -c - >/dev/null; then
  echo 'Блок вставился с искажениями (контрольная сумма не сошлась). Ничего не изменено.' >&2
  exit 1
fi
bash -n "$stage/update-fw.sh"
python3 -I -c 'import sys; compile(open(sys.argv[1], "rb").read(), sys.argv[1], "exec")' "$stage/fw-menu"

# Раскладывает стартовый кэш; уже существующие файлы кэша не трогает.
install_seed() {
  install -d -m 0700 "$FW/scanner-cache"
  awk -v fw="$FW" '
    /^### / {
      path = ($2 ~ /^asn_AS[0-9]+\.cache$/) ? fw "/" $2 : fw "/scanner-cache/" $2
      skip = (system("[ -e \"" path "\" ]") == 0)
      next
    }
    !skip { print > path }
  ' "$stage/seed.txt"
}

DEFAULT_ASN='# ФГУП «ГРЧЦ» (Главный радиочастотный центр)
AS61280
AS196641
AS213853
# ФГУП «Госкорпорация по ОрВД»
AS51932
# ФГУП «ЦТСПИ МГА»
AS34500'

detect_admin() {
python3 -I - <<'PY'
import ipaddress
import os
import re
import subprocess

def valid(value):
    try:
        address = ipaddress.ip_address(value.strip("[]"))
    except ValueError:
        return ""
    if address.version == 6 and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    return str(address)

connection = os.environ.get("SSH_CONNECTION", "").split()
client = valid(connection[0]) if connection else ""
if not client:
    for command in (("who", "-m", "--ips"), ("who", "am", "i")):
        result = subprocess.run(command, text=True, capture_output=True, check=False)
        match = re.search(r"\(([^()]*)\)\s*$", result.stdout.strip())
        client = valid(match.group(1)) if match else ""
        if client:
            break
if not client:
    pids = set()
    pid = os.getppid()
    for _ in range(32):
        if pid <= 1 or pid in pids:
            break
        pids.add(pid)
        try:
            pid = int(open(f"/proc/{pid}/stat").read().split(") ", 1)[1].split()[1])
        except (OSError, ValueError, IndexError):
            break
    session = os.environ.get("XDG_SESSION_ID", "")
    if session:
        result = subprocess.run(("loginctl", "show-session", session, "-p", "Leader", "--value"),
                                text=True, capture_output=True, check=False)
        if result.stdout.strip().isdigit():
            pids.add(int(result.stdout.strip()))
    result = subprocess.run(("ss", "-Htnp", "state", "established"), text=True,
                            capture_output=True, check=False)
    for line in result.stdout.splitlines():
        if not any(f"pid={pid}," in line for pid in pids) or "sshd" not in line:
            continue
        fields = line.split()
        if len(fields) > 4:
            client = valid(fields[-2].rsplit(":", 1)[0])
            if client:
                break
print(client)
PY
}

# ---------------------------------------------------------------- обновление
if [ "$mode" = upgrade ]; then
  echo
  echo 'Найдена установка в /opt/fw: обновляю скрипты, настройки и списки не трогаю.'
  install -d -m 0700 /root/fw-rollbacks
  backup=$(mktemp -d /root/fw-rollbacks/upgrade.XXXXXXXX)
  cp -p "$FW/update-fw.sh" "$backup/update-fw.sh"
  for path in "$MENU" "$SERVICE" "$TIMER" "$NFT_DROPIN"; do
    if [ -f "$path" ]; then cp -p "$path" "$backup/${path##*/}"; fi
  done
  # Копий отката хранится не больше 10: самые старые удаляются, только что созданная остаётся.
  # Считаются только каталоги upgrade.XXXXXXXX (так их называет mktemp); только что созданная не удаляется, даже если у старых «будущее» время.
  find /root/fw-rollbacks -maxdepth 1 -type d -regextype posix-extended -regex '.*/upgrade\.[A-Za-z0-9]{8}' -exec test -e '{}/fw-menu' \; -printf '%T@ %p\n' 2>/dev/null \
    | sort -rn | cut -d' ' -f2- | grep -vxF -- "$backup" | tail -n +10 | while IFS= read -r old_backup; do
    rm -rf -- "$old_backup"
  done || true

  install -m 0755 "$stage/update-fw.sh" "$FW/.update-fw.new"
  mv -fT "$FW/.update-fw.new" "$FW/update-fw.sh"
  install -d /usr/local/sbin
  install -m 0755 "$stage/fw-menu" "$MENU.new"
  mv -fT "$MENU.new" "$MENU"
  install -m 0644 "$stage/fw-update.service" "$SERVICE"
  install -m 0644 "$stage/nftables-restore.conf" "$FW/nftables-restore.conf"
  if [ -e "$NFT_DROPIN" ] || [ -s "$FW/fw.nft" ]; then
    install -d -m 0755 "${NFT_DROPIN%/*}"
    install -m 0644 "$stage/nftables-restore.conf" "$NFT_DROPIN"
  fi
  if [ ! -f "$TIMER" ]; then install -m 0644 "$stage/fw-update.timer" "$TIMER"; fi
  install -m 0644 "$stage/fw-early.service" "$EARLY_SERVICE"
  systemctl enable fw-early.service </dev/null >/dev/null 2>&1 || echo 'WARN: не удалось включить раннюю загрузку правил: systemctl enable fw-early.service' >&2
  install -m 0644 "$stage/fw-watchdog.service" "$WD_SERVICE"
  install -m 0644 "$stage/fw-watchdog.timer" "$WD_TIMER"
  systemctl daemon-reload </dev/null
  if systemctl enable fw-watchdog.timer </dev/null >/dev/null 2>&1 && systemctl restart fw-watchdog.timer </dev/null >/dev/null 2>&1; then
    echo 'Сторож правил включён: раз в 5 минут проверяет, что правила на месте, и возвращает их, если их сняли.'
  else
    echo 'WARN: не удалось включить сторож правил: systemctl enable --now fw-watchdog.timer' >&2
  fi
  "$MENU" --ensure-motd </dev/null >/dev/null 2>&1 || true   # уведомление о новой версии при входе по SSH
  if [ -f "$FW/v2dat" ]; then
    mv -f "$FW/v2dat" "$backup/v2dat"
    echo 'v2dat больше не нужен: геобазу разбирает сам скрипт. Файл перенесён в резервную копию.'
  fi
  for name in asn.txt extra.txt trusted.txt; do
    if [ ! -e "$FW/$name" ]; then : > "$FW/$name"; fi
  done
  install_seed
  if ! grep -q "^[[:space:]]*LAN_ALLOW=" "$FW/fw.conf" && ! grep -q "^[[:space:]]*LAN_ALLOW=" "$FW/local.conf" 2>/dev/null; then
    echo 'LAN_ALLOW выключен. Для включения добавь LAN_ALLOW="нужная_подсеть" в /opt/fw/local.conf.'
  fi
  ssh_client=$(detect_admin)
  if [ -n "$ssh_client" ] && ! sed "s/#.*//; s/[[:space:]]//g" "$FW/trusted.txt" | grep -Fxq "$ssh_client"; then
    printf "%s  # авто, добавлен %s\n" "$ssh_client" "$(date +%F)" >> "$FW/trusted.txt"
    echo "Адрес администратора ($ssh_client) добавлен в trusted.txt."
  fi

  "$MENU" --profile </dev/null || true
  echo
  echo 'Пробный запуск (правила не меняются):'
  if "$FW/update-fw.sh" --dry </dev/null; then
    echo
    echo 'Обновление установлено. Действующие правила пока прежние.'
    if systemctl is-enabled --quiet fw-update.service </dev/null && systemctl is-enabled --quiet fw-update.timer </dev/null; then
      echo 'Применить новые правила с подтверждением и автооткатом: fw-menu → 4 → 2'
      echo 'Команда systemctl start fw-update.service применяет сразу, без подтверждения и отката.'
    else
      echo 'Автозапуск сейчас выключен: без него правила не обновляются и не поднимутся после перезагрузки.'
      echo 'Применить и включить автозапуск с подтверждением и автооткатом: fw-menu → 4 → 2'
    fi
  else
    echo
    echo 'Скрипты обновлены, но пробный запуск не прошёл: причина выше.' >&2
    echo 'Действующие правила не тронуты.' >&2
  fi
  echo "Откат скриптов: cp -p $backup/update-fw.sh $FW/update-fw.sh && cp -p $backup/fw-menu $MENU"
  if dpkg -s golang-go >/dev/null 2>&1; then
    echo 'Go этому файрволу больше не нужен. Если он стоял только ради него: apt-get purge golang-go && apt-get autoremove'
  fi
  exit 0
fi

# ----------------------------------------------------------- новая установка
PROFILE='не определён'; PORTS=''; NODE_PORTS=''; HOOK=input
while IFS='=' read -r key value; do
  case "$key" in
    PROFILE) PROFILE=$value ;;
    PORTS) PORTS=$value ;;
    NODE_PORTS) NODE_PORTS=$value ;;
    HOOK) HOOK=$value ;;
  esac
done < <(python3 -I "$stage/fw-menu" --suggest 2>/dev/null </dev/null || true)
[ "$HOOK" = prerouting ] || HOOK=input

echo
echo "Сервер: $PROFILE"
python3 -I "$stage/fw-menu" --profile 2>/dev/null </dev/null | sed -n '/^  [A-Z]/p' || true
if [ -n "$PORTS" ]; then
  echo "Клиенты подключаются на порты: $PORTS"
else
  echo 'Порты клиентских подключений определить не удалось: укажи их сам.'
  echo 'Это внешние порты Inbound. Порт 80 не указывай: через него продлевается сертификат.'
fi

geo_ports=${FW_GEO_PORTS:-}
if [ -z "$geo_ports" ]; then
  ask geo_ports 'Порты для геофильтра через пробел' "$PORTS"
fi
read -r -a geo_port_list <<< "$geo_ports"
if ! valid_ports "${geo_port_list[@]}"; then
  echo 'Нужен хотя бы один порт от 1 до 65535. Без диалога задай FW_GEO_PORTS. Ничего не установлено.' >&2
  exit 1
fi
geo_ports="${geo_port_list[*]}"
case " $geo_ports " in
  *" 80 "*) echo 'Внимание: порт 80 под геофильтром сломает продление сертификата Let'\''s Encrypt.' ;;
esac
# SSH-порт и геофильтр (установка)
ssh_found=$(timeout 5 sshd -T 2>/dev/null | awk 'tolower($1)=="port" {print $2}') || ssh_found=''
ssh_conn=${SSH_CONNECTION:-}
ssh_conn=${ssh_conn##* }
case "$ssh_conn" in ''|*[!0-9]*) ssh_conn='' ;; esac
for ssh_port in $(printf '%s
' $ssh_found $ssh_conn | sort -u); do
  case " $geo_ports " in
    *" $ssh_port "*) echo "Внимание: порт SSH $ssh_port входит в геофильтр — вход по SSH будет только из России и с доверенных адресов (адрес этого подключения добавится в доверенные). Если так не задумано, укажите порты без SSH." ;;
  esac
done
# конец проверки SSH-порта

panel_ip=''
if [ -n "$NODE_PORTS" ]; then
  echo "Порт управления нодой ($NODE_PORTS) сейчас открыт для всех адресов."
  panel_ip=${FW_PANEL_IP:-}
  if [ -z "$panel_ip" ]; then
    ask panel_ip 'IP панели, чтобы пускать на этот порт только её (Enter — пропустить)' ''
  fi
  if [ -n "$panel_ip" ]; then
    read -r -a panel_list <<< "$panel_ip"
    panel_ip=$(python3 -I - "${panel_list[@]}" <<'PY'
import ipaddress
import sys
try:
    networks = []
    for value in " ".join(sys.argv[1:]).replace(",", " ").split():
        if "%" in value:
            raise ValueError(f"{value}: укажи адрес без зоны интерфейса")
        network = ipaddress.ip_network(value)
        if network.version == 6 and network.prefixlen >= 96 and network.network_address.ipv4_mapped is not None:
            network = ipaddress.ip_network((network.network_address.ipv4_mapped, network.prefixlen - 96))
        networks.append(network)
    if any(network.prefixlen == 0 for network in networks):
        raise ValueError("сеть /0")
    if any(network.prefixlen < (4 if network.version == 4 else 7) for network in networks):
        raise ValueError("слишком широкая сеть")
except ValueError as error:
    sys.exit(f"Адрес панели не распознан: {error}")
print(" ".join(dict.fromkeys(str(getattr(n.network_address, "ipv4_mapped", None) or n.network_address) if n.prefixlen == n.max_prefixlen else str(n) for n in networks)))
PY
    ) || { echo 'Ничего не установлено.' >&2; exit 1; }
  fi
fi

lan_default=""
server_ip=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for (i=1; i<=NF; i++) if ($i=="src") {print $(i+1); exit}}' || true)
lan_candidate=$(python3 -I - "$server_ip" <<'PY'
import ipaddress, sys
try:
    address = ipaddress.ip_address(sys.argv[1])
except ValueError:
    address = None
for subnet in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10"):
    if address is not None and address in ipaddress.ip_network(subnet):
        print(subnet)
        break
PY
)
if [ -n "$lan_candidate" ]; then
  ask enable_lan "Адрес сервера $server_ip находится в $lan_candidate. Разрешить эту подсеть через LAN_ALLOW? да/нет" да
  case "$enable_lan" in да|Да|ДА|yes|Yes|YES|y|Y|1) lan_default=$lan_candidate ;; esac
fi

# --- вопрос про blocklist.de ---
blocklist_ssh=${FW_BLOCKLIST_SSH:-}
if [ -z "$blocklist_ssh" ]; then
  echo 'Список blocklist.de: адреса, замеченные в переборе SSH за последние 48 часов, блокируются на портах SSH.'
  echo 'Доверенные адреса не затрагиваются. Список обновляется каждые 6 часов.'
  ask blocklist_ssh 'Включить блокировку по blocklist.de? да/нет' 'да'
fi
case "$blocklist_ssh" in
  да|Да|ДА|yes|Yes|YES|y|Y|1) blocklist_ssh=да ;;
  нет|Нет|НЕТ|no|No|NO|n|N|0) blocklist_ssh=нет ;;
  *) echo 'Для blocklist.de нужен ответ да или нет (FW_BLOCKLIST_SSH). Ничего не установлено.' >&2; exit 1 ;;
esac
# --- конец вопроса про blocklist.de ---
install -d -m 0755 /opt
mkdir -m 0700 "$FW"
{
  echo 'ZKEEN_URL="https://github.com/jameszeroX/zkeen-ip/releases/latest/download/zkeenip.dat"'
  echo 'GEO_TAG="ru"'
  echo 'MIN_RU=1000'
  echo 'API_PORTS=""'
  echo 'API_ALLOW=""'
  printf 'LAN_ALLOW="%s"\n' "$lan_default"
  printf 'GEO_PORTS="%s"\n' "$geo_ports"
  printf 'HOOK="%s"\n' "$HOOK"
} > "$FW/fw.conf"
printf '%s\n' "$DEFAULT_ASN" > "$FW/asn.txt"
: > "$FW/extra.txt"
: > "$FW/trusted.txt"
ssh_client=$(detect_admin)
if [ -n "$ssh_client" ]; then
  printf "%s  # авто, добавлен %s\n" "$ssh_client" "$(date +%F)" > "$FW/trusted.txt"
  echo "Адрес этого SSH-подключения ($ssh_client) добавлен в доверенные."
else
  echo 'WARN: адрес администратора не определён. Добавь свой IPv4/IPv6 в /opt/fw/trusted.txt до применения правил.' >&2
fi
if [ -n "$panel_ip" ]; then
  printf "# BEGIN FW-MENU API\nAPI_PORTS='%s'\nAPI_ALLOW='%s'\n# END FW-MENU API\n" "$NODE_PORTS" "$panel_ip" > "$FW/local.conf"
  echo "Порт $NODE_PORTS будет открыт только для: $panel_ip"
fi

if [ "$blocklist_ssh" = нет ]; then
  printf '# BEGIN FW-MENU BLOCKLIST\nBLOCKLIST_SSH=0\n# END FW-MENU BLOCKLIST\n' >> "$FW/local.conf"
  echo 'blocklist.de выключен. Включить: fw-menu → 2 → 7.'
else
  echo 'blocklist.de включён: SSH-перебор с адресов из списка будет блокироваться.'
fi

install_seed
install -m 0755 "$stage/update-fw.sh" "$FW/update-fw.sh"
install -d /usr/local/sbin
install -m 0755 "$stage/fw-menu" "$MENU"
install -m 0644 "$stage/fw-update.service" "$SERVICE"
install -m 0644 "$stage/fw-update.timer" "$TIMER"
install -m 0644 "$stage/nftables-restore.conf" "$FW/nftables-restore.conf"
install -d -m 0755 "${NFT_DROPIN%/*}"
install -m 0644 "$stage/nftables-restore.conf" "$NFT_DROPIN"
install -m 0644 "$stage/fw-early.service" "$EARLY_SERVICE"
install -m 0644 "$stage/fw-watchdog.service" "$WD_SERVICE"
install -m 0644 "$stage/fw-watchdog.timer" "$WD_TIMER"
systemctl daemon-reload </dev/null
systemctl enable fw-early.service </dev/null >/dev/null 2>&1 || echo 'WARN: не удалось включить раннюю загрузку правил: systemctl enable fw-early.service' >&2
if systemctl enable fw-watchdog.timer </dev/null >/dev/null 2>&1 && systemctl restart fw-watchdog.timer </dev/null >/dev/null 2>&1; then
  echo 'Сторож правил включён: раз в 5 минут проверяет, что правила на месте, и возвращает их, если их сняли.'
else
  echo 'WARN: не удалось включить сторож правил: systemctl enable --now fw-watchdog.timer' >&2
fi
"$MENU" --ensure-motd </dev/null >/dev/null 2>&1 || true   # уведомление о новой версии при входе по SSH

if [ "$HOOK" = prerouting ]; then
  echo 'Inbound опубликован из Docker-контейнера: фильтр ставится на prerouting.'
fi
echo
echo 'Пробный запуск (правила не применяются):'
if "$FW/update-fw.sh" --dry </dev/null; then
  echo
  echo 'Установлено. Правила ещё не включены.'
  echo 'Включить: fw-menu → «Проверить и применить правила» → «Применить правила и включить таймер».'
else
  echo
  echo 'Файлы установлены, но пробный запуск не прошёл: причина выше.' >&2
  echo 'Правила не включены. Исправь причину и запусти: /opt/fw/update-fw.sh --dry' >&2
fi
}
fw_install_main "$@"
INSTALL_FW
