# Звіт до практикуму №8 (варіант 5, Кінотека): аудит безпеки «до / після»

Студент: Тихенко Микола, ІМ-42.
Цілі варіанта 5: **SQLi** — фільтр `genre`; **XSS** — `title`/`director`; **CSRF** — форма оцінки `rating`; **небезпечна дія** — видалення фільму через GET без підтвердження.

## Як проводилась перевірка
* **«ДО»** — навмисно вразлива копія `tests/vulnerable_demo/vulnerable.php` (SQL конкатенацією, без екранування, без токена, видалення через GET, `display_errors=1`).
  Атаки справді виконані проти неї; вивід — `docs/lab8_raw/vulnerable_demo_BEFORE.txt`.
* **«ПІСЛЯ»** — реальний застосунок (`movies.php`, `api.php`, `api_add.php`, `api_list.php`). Перевірка скриптами `tests/security_check.sh` та `tests/api_smoke.sh`;
  вивід — `docs/lab8_raw/security_check.txt`, `api_smoke.txt`.
* Середовище: PHP 8.3.6 (`php -S`), MariaDB 10.11, запити надсилались через `curl` (тобто в обхід HTML-форм і JS браузера).
* Також виконано статичний аудит: `grep` усіх `query/prepare/exec` — жодної конкатенації `$_GET/$_POST`; єдине місце з конкатенацією — `LIMIT` у `topRated()`, значення там попередньо приведене до `int` і обмежене 1–100.

## Підсумок

| # | Вразливість | Payload | ДО | ПІСЛЯ |
|---|---|---|---|---|
| 1 | SQL-ін'єкція (`genre`) | `' OR '1'='1` | повернуто **всі 1007 рядків**; `UNION SELECT version(),user()` розкрив версію БД і користувача | `{"success":true,"data":[]}`, 0 рядків |
| 2 | XSS (`title`/`director`) | `<script>alert(1)</script>`, `<img src=x onerror=alert(1)>` | у HTML сирі `<script>…` і `<img onerror>` — виконаються при кожному перегляді (stored XSS) | у HTML лише `&lt;script&gt;…`; сирих `<script>` — 0 |
| 3 | CSRF (оцінка `rating`) | POST без токена / зі `csrf_token=deadbeef` | без токена рейтинг фільму змінився 5.93 → 1.00 | **403** в обох випадках; з чинним токеном — 302 (дію виконано) |
| 4 | Валідація | `title=&director=&year=-1&genre=&rating=abc` | у БД пишеться «сміття» | сторінка: повідомлення про помилку; API: **400** з переліком полів; у БД нічого не записано |
| 5 | Небезпечна дія (GET-видалення) | `GET ?delete=2` | `deleted` — фільм id=2 видалено | `GET movies.php?action=delete&id=2` нічого не видаляє (фільмів до/після: 1006/1006) |
| 6 | «Сирі» помилки | `genre='`; вимкнена БД | `Fatal error: Uncaught PDOException: SQLSTATE[42000] … шлях до файлу, стек` | HTTP 500 + «Сталася внутрішня помилка», у відповіді `PDOException` — 0 разів, деталі в `error_log` |

## 1. SQL-ін'єкція
Payload: `' OR '1'='1` у `genre` (`movies.php?genre=…`, `api.php?resource=movies&genre=…`), також `q=%' OR '1'='1` в `api_list.php`.
* ДО (`vulnerable.php`):
  ```php
  $sql = "SELECT * FROM movies WHERE genre = '$genre'";   // $genre береться з $_GET без обробки
  ```
  Результат: умова `OR '1'='1'` завжди істинна → повернуто всю таблицю; `UNION SELECT` дозволяє читати довільні дані (версія БД, користувач).
* ПІСЛЯ (`lib/repository.php`, `findMovies()`/`findByGenre()`):
  ```php
  $where[] = 'genre = :genre';  $params[':genre'] = $filters['genre'];
  $stmt = $pdo->prepare($sql);  $stmt->execute($params);
  ```
  Значення передається окремо від тексту запиту, тому весь рядок `' OR '1'='1` сприймається як звичайний жанр, якого не існує. Для `LIKE` додатково екрановано `%`/`_` (`escapeLike()`).

## 2. XSS
Payload: `<script>alert(1)</script>` у `title`, `<img src=x onerror=alert(1)>` у `director` (додавання через форму `movies.php` напряму curl'ом).
* ДО: `echo '<td>' . $row['title'] . '</td>';` → у HTML `<td><script>alert(1)</script></td>`; браузер виконає скрипт кожного, хто відкриє список.
* ПІСЛЯ: сервер — `e()` = `htmlspecialchars($v, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8')` у всіх місцях виводу `movies.php`:
  ```php
  <td><?= e($m['title']) ?></td>
  ```
  Клієнт (`script.js`) будує DOM через `createElement`/`textContent`; `innerHTML` лишився лише для статичних літералів без даних користувача
  (`rating.innerHTML = 'Рейтинг: <span …>'`). Додатково заголовок `Content-Security-Policy: script-src 'self'` забороняє inline-скрипти (глибокий захист).
* Результат: `<td>&lt;script&gt;alert(1)&lt;/script&gt;</td>`, `<td>&lt;img src=x onerror=alert(1)&gt;</td>`.
* **Виконання скрипта перевірено у DOM-рушії** (`tests/browser_xss/xss_dom_test.js`, jsdom із `runScripts: "dangerously"`, `alert` перехоплюється; для `<img src=x onerror=…>` імітується подія `error`, яку браузер генерує, коли `src=x` не завантажується).
  Той самий запис у БД (`title=<script>alert(1)</script>`, `director=<img src=x onerror=alert(1)>`, `genre=XSSDEMO`) відкрито на трьох сторінках:

  | Сторінка | `alert` спрацював | вставлених `<script>` | `<img onerror>` | payload видно як текст |
  |---|---|---|---|---|
  | ДО: вразлива копія | **2** | 1 | 1 | ні |
  | ПІСЛЯ: `movies.php` (серверний вивід) | **0** | 0 | 0 | так |
  | ПІСЛЯ: `index.php` (AJAX, `script.js`) | **0** | 0 | 0 | так |

  Вивід — `docs/lab8_raw/xss_dom_test.txt`. jsdom не застосовує заголовок CSP, тож цей результат показує захист саме екрануванням/`textContent`, а CSP — додатковий шар зверху.
* Обмеження: це DOM-рушій, а не повноцінний браузер (Chrome/Firefox). Для демонстрації викладачеві можна додатково ввести payload у форму й побачити в браузері, що вікно alert не з'являється.

## 3. CSRF
Перевірка: POST на `movies.php` (форма оцінки) без токена та зі старим токеном; те саме для `api.php`/`api_add.php`.
* ДО: `vulnerable.php` приймає POST без жодної перевірки — сторонній сайт може автоматично надіслати форму від імені користувача.
* ПІСЛЯ (`bootstrap.php`, `movies.php`):
  ```php
  // у кожній формі:
  <input type="hidden" name="csrf_token" value="<?= e($token) ?>">
  // при обробці POST:
  if (!csrfValid($_POST['csrf_token'] ?? null)) { http_response_code(403); exit('Недійсний CSRF-токен'); }
  // csrfValid() = hash_equals($_SESSION['csrf_token'] ?? '', $token); токен = bin2hex(random_bytes(32))
  ```
  Для API токен видається `GET api.php?resource=csrf` і передається заголовком `X-CSRF-Token`. Cookie сесії має `HttpOnly` і `SameSite=Lax`.
* Результат: без токена → **403**, зі старим (`deadbeef`) → **403**, з чинним → **302**.

## 4. Валідація на сервері
Запит напряму (curl), в обхід `required`: порожні `title/director/genre`, `year=-1`, `rating=abc`.
* ДО: значення потрапляли б у БД без перевірки.
* ПІСЛЯ: `validateMovieInput()` (`lib/repository.php`) перевіряє непорожність і довжину рядків, `year` ∈ [1888; поточний+5], `rating` ∈ [1; 10]. Сторінка показує перелік помилок,
  API відповідає **400** + `fields`. Smoke-тести: без полів → 400, від'ємний рік → 400, `rating=99` → 400.

## 5. Небезпечні дії через GET
* ДО: `GET ?delete=2` одразу видаляє запис (достатньо посилання, навіть краулера).
* ПІСЛЯ: видалення лише `POST` + CSRF-токен + підтвердження `confirm()` (`movies.js`, атрибут `data-confirm` на формі).
  Пояснення: `confirm()` — лише зручність для користувача, його обходить curl; **реальний захист — POST і токен на сервері**.
  `GET movies.php?action=delete&id=2` і `GET delete.php?id=2` нічого не видаляють.

## 6. Обробка помилок
* ДО: `display_errors=1` → користувач бачить `Fatal error: Uncaught PDOException: SQLSTATE[42000] … 1064 You have an error in your SQL syntax …` зі шляхом до файлу й стеком.
* ПІСЛЯ (`bootstrap.php`): `display_errors=0`, `log_errors=1`, глобальний `set_exception_handler` пише деталі в `error_log()`, а користувачу віддає загальне повідомлення
  (HTML або JSON, код 500). Перевірено вимкненою БД: відповідь — «Сталася внутрішня помилка. Спробуйте пізніше.» / `{"success":false,"error":"Внутрішня помилка сервера…"}`;
  у лозі — `[kinoteka] PDOException: SQLSTATE[HY000] [2002] Connection refused in …/db.php:47`.

## Відповідність завданню варіанта 5
Завдання для варіанта 5 містить рівно чотири цілі: SQLi (`genre`), XSS (`title`/`director`), CSRF (форма `rating`) і видалення фільму через GET без підтвердження — усі перевірено й усунено (розділи 1, 2, 3, 5), додатково виконано кроки 4 (валідація) і 6 (помилки).
Пункти інших варіантів про «перевірку прав/власника» (наприклад, редагування чужого запису) до варіанта 5 не належать; автентифікації в Кінотеці немає.
CSRF-токен прив'язано до сесії, а не до окремої форми — для навчального завдання цього достатньо.

## Як відтворити
```bash
mysql -uroot --default-character-set=utf8mb4 < sql/schema.sql
php -S 127.0.0.1:8080 &
bash tests/security_check.sh          # «ПІСЛЯ»: SQLi / XSS / CSRF / валідація / GET-видалення
bash tests/api_smoke.sh               # коди 200/201/400/403/404/405
php -S 127.0.0.1:8081 -t tests/vulnerable_demo &     # «ДО»: вразлива копія (лише для демонстрації)
curl -G "http://127.0.0.1:8081/vulnerable.php" --data-urlencode "genre=' OR '1'='1"
# виконання XSS у DOM-рушії (потрібен Node.js; у БД має бути запис із payload, жанр XSSDEMO):
(cd tests/browser_xss && npm i jsdom && node xss_dom_test.js)
```
