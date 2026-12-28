# DUSTX Free Proxy

Free public proxies by country, re-checked about every 30 minutes, and a Chrome extension that connects the whole browser to one of them in one click. The list is only a set of candidates: the browser checks by itself which of them answer from its own network and shows only those countries.

- List: https://onlystean.github.io/dustx-free-proxy/list.json
  (mirrors: `https://raw.githubusercontent.com/onlystean/dustx-free-proxy/gh-pages/list.json`, `https://cdn.jsdelivr.net/gh/onlystean/dustx-free-proxy@gh-pages/list.json`)
- Sources: public proxy lists on GitHub (`scan/scan.py`), checked by GitHub Actions (`.github/workflows/scan.yml`). No own servers.
- Check, three new connections per proxy in every run: proxy handshake + certificate-verified TLS to www.cloudflare.com + `/cdn-cgi/trace` (exit IP, country, latency), then www.google.com `/generate_204` twice. Free proxies drop a part of new connections, so three samples tell a steady proxy from a lucky one. Proxies that tamper with TLS fail.
- Extension (`ext/`, Manifest V3, no own servers, no telemetry): on popup open it checks up to 300 candidates through the browser itself (exit country + a Google request, each on a new connection) and lists the countries that answered; connecting tries several servers at once; while connected the server is checked every 30 seconds and replaced by another one of the same country when it stops answering.

## list.json

```
{"t": unix time, "n": candidates, "ok": alive, "c": {"US": [["http", "1.2.3.4", 8080, 512, 7, 96], ...], ...}, "v": "1.3.0"}
```

`v`: newest extension release (GitHub releases/latest); the popup offers **Update** when it is above its own version.

Entry: `[scheme (http | socks4 | socks5), host, port, ms (measured from the GitHub runner), streak (runs in a row with an answer from Google), q (0..100: how steady the proxy has been over the last runs)]`. Per country: steady first, then fast, at most 40. A proxy that answers the GitHub runner may not answer you: the extension checks from your own network.

## Warning

Public proxies are run by unknown people. The operator can see which sites you open and the content of plain-HTTP pages. Use them for one-off checks ("how does this site look from country X"), not for logins to important accounts.

## RU

Бесплатные публичные прокси по странам с проверкой примерно каждые 30 минут и расширение Chrome: весь браузер через выбранную страну в один клик. Список содержит только кандидатов: браузер сам проверяет, какие серверы отвечают из вашей сети, и показывает только эти страны. Прокси держат неизвестные люди: оператор видит, какие сайты вы открываете. Для разовых проверок, не для входа в важные аккаунты.

License: MIT
