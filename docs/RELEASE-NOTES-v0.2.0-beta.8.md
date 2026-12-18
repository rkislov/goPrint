# GoPrint v0.2.0-beta.8

18 декабря 2026 г. · Кислов Роман Сергеевич · Apache-2.0

Выпуск обновляет HTTP-зависимости, Linux-пакеты и руководства. Сервер собран с Go 1.26.12 и golang.org/x/net v0.64.0. В README появились снимки очереди на компьютере и телефоне, диагностики подключений и брендирования.

## Выбор пакета

- ALT Linux 10 и 11 — RPM для p10 и p11, x86_64 и aarch64.
- Ubuntu 24.04 LTS — DEB для amd64 и arm64. Astra Linux SE 1.8 — DEB для amd64.
- CentOS Stream 9 и РЕД ОС 8 — отдельные RPM для x86_64 с обозначениями el9 и redos8.
- Для ручной установки доступны архивы Linux amd64 и arm64.

Перед обновлением сохраните копию настроек, базы и каталога данных. Сверьте SHA-256 пакета с SHA256SUMS. После обновления выполните `sudo systemctl restart goprint` и проверьте очередь. При первой установке выполните `sudo goprint-setup`, затем `sudo systemctl enable --now goprint`.

[Установка и результаты проверки beta.7 в девяти виртуальных машинах](https://github.com/rkislov/goPrint/blob/v0.2.0-beta.8/docs/LINUX-PACKAGES.md) · [Руководство администратора](https://github.com/rkislov/goPrint/blob/v0.2.0-beta.8/docs/ADMINISTRATOR.md) · [Руководство пользователя](https://github.com/rkislov/goPrint/blob/v0.2.0-beta.8/docs/USER.md)

## Интерфейс GoPrint

![Печать и выбор принтера](https://raw.githubusercontent.com/rkislov/goPrint/v0.2.0-beta.8/docs/images/overview-print.png)

<details>
<summary>Мобильная очередь, диагностика и брендирование</summary>

<img src="https://raw.githubusercontent.com/rkislov/goPrint/v0.2.0-beta.8/docs/images/overview-mobile.png" width="330" alt="Мобильная очередь">

![Проверка подключений](https://raw.githubusercontent.com/rkislov/goPrint/v0.2.0-beta.8/docs/images/overview-diagnostics.png)

![Оформление портала](https://raw.githubusercontent.com/rkislov/goPrint/v0.2.0-beta.8/docs/images/overview-branding.png)

</details>
