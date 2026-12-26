# DUSTX Free Proxy

Free public proxies by country, re-checked every 30 minutes, and a Chrome extension that connects the whole browser to one of them in one click.

- List: https://onlystean.github.io/dustx-free-proxy/list.json
  (mirrors: `https://raw.githubusercontent.com/onlystean/dustx-free-proxy/gh-pages/list.json`, `https://cdn.jsdelivr.net/gh/onlystean/dustx-free-proxy@gh-pages/list.json`)
- Sources: public proxy lists on GitHub (`scan/scan.py`), checked by GitHub Actions (`.github/workflows/scan.yml`). No own servers.
- Check: proxy handshake + certificate-verified TLS to www.cloudflare.com + `/cdn-cgi/trace` (exit IP, country, latency). Proxies that tamper with TLS fail.

## list.json

```
{"t": unix time, "n": candidates, "ok": alive, "c": {"US": [["http", "1.2.3.4", 8080, 512, 7], ...], ...}, "v": "1.2.0"}
```

`v`: newest extension release (GitHub releases/latest); the popup offers **Update** when it is above its own version.

Entry: `[scheme (http | socks4 | socks5), host, port, ms (measured from the GitHub runner), streak (checks passed in a row)]`. Per country: stable first, then fast, at most 20.

## Warning

Public proxies are run by unknown people. The operator can see which sites you open and the content of plain-HTTP pages. Use them for one-off checks ("how does this site look from country X"), not for logins to important accounts.

## RU

Бесплатные публичные прокси по странам с проверкой каждые 30 минут и расширение Chrome: весь браузер через выбранную страну в один клик. Прокси держат неизвестные люди: оператор видит, какие сайты вы открываете. Для разовых проверок, не для входа в важные аккаунты.

License: MIT
