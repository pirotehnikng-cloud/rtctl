# rtctl

```text
   ╭────────────────────╮
   │   ◆──╮   ╭──► VPN  │   rtctl
   │      ├───┤         │   Smart router & AmneziaWG assistant
   │   ◆──╯   ╰──► ISP  │
   ╰────────────────────╯
```

**rtctl** — CLI-утилита на Rust и будущий MCP-сервер для плагина Antigravity, который помогает настраивать домашние роутеры (начиная с **Keenetic**), устанавливать **AmneziaWG**, оптимизировать маршруты под слабое железо (например, *Keenetic Start*) и безопасно применять изменения с бэкапом и откатом.

## Структура workspace
- `crates/core` — общие модели, `RouterTier` (`Low` / `Mid` / `High`), `ChangePlan`, бэкапы.
- `crates/amnezia` — парсер и валидатор `.conf` файлов AmneziaWG / WireGuard (`Jc/Jmin/Jmax/S1/S2/H1-H4`).
- `crates/keenetic` — профили моделей Keenetic, генерация NDM CLI команд (`dry-run`) и агрегация IPv4 CIDR маршрутов.
- `crates/cli` — бинарник `rtctl`.

## Быстрый старт
```bash
cargo test --workspace

# Распарсить конфиг AmneziaWG
cargo run -p rtctl -- parse path/to/amnezia.conf

# Построить план команд для Keenetic (dry-run)
cargo run -p rtctl -- plan path/to/amnezia.conf --model "Keenetic Start" --iface Wireguard0

# Схлопнуть (агрегировать) список IPv4-маршрутов
cargo run -p rtctl -- optimize-routes routes.txt --model "Keenetic Start"
```
