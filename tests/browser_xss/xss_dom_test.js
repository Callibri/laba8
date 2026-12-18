// Практикум №8, крок 2: чи ВИКОНУЄТЬСЯ скрипт при відкритті сторінки (DOM-рушій jsdom, runScripts: "dangerously").
// Запуск:  cd tests/browser_xss && npm i jsdom && node xss_dom_test.js [http://127.0.0.1:8080] [http://127.0.0.1:8081]
// Перед цим у БД має бути фільм: title=<script>alert(1)</script>, director=<img src=x onerror=alert(1)>, genre=XSSDEMO.
const { JSDOM, CookieJar } = require('jsdom');
const SECURE = process.argv[2] || 'http://127.0.0.1:8080';
const VULN   = process.argv[3] || 'http://127.0.0.1:8081';

async function open(url, { ajax = false } = {}) {
  const alerts = [];
  const dom = await JSDOM.fromURL(url, {
    runScripts: 'dangerously', resources: 'usable', pretendToBeVisual: true, cookieJar: new CookieJar(),
    beforeParse(w) {
      w.alert = (m) => alerts.push(String(m));                   // «вікно alert» = факт виконання чужого JS
      w.fetch = (u, o) => fetch(new URL(u, url), o);              // jsdom не має fetch — підставляємо Node fetch
    },
  });
  await new Promise(r => setTimeout(r, ajax ? 1500 : 600));     // дочекатися завантаження скриптів/AJAX
  const d = dom.window.document;
  // img src=x не завантажується → браузер генерує подію error; імітуємо її, щоб спрацював атрибут onerror
  d.querySelectorAll('img[onerror]').forEach(img => img.dispatchEvent(new dom.window.Event('error')));
  await new Promise(r => setTimeout(r, 100));
  return {
    alerts: alerts.length,
    injectedScriptTags: [...d.querySelectorAll('script:not([src])')].length,
    injectedImgOnerror: d.querySelectorAll('img[onerror]').length,
    visibleTextHasPayload: d.body.textContent.includes('<script>alert(1)</script>'),
  };
}

(async () => {
  const rows = [
    ['ДО   вразлива копія      ', await open(`${VULN}/vulnerable.php?genre=XSSDEMO`)],
    ['ПІСЛЯ movies.php (сервер)', await open(`${SECURE}/movies.php?genre=XSSDEMO`)],
    ['ПІСЛЯ index.php (AJAX)   ', await open(`${SECURE}/index.php`, { ajax: true })],
  ];
  for (const [name, r] of rows) {
    console.log(`${name} | alert спрацював: ${r.alerts} | вставлених <script>: ${r.injectedScriptTags} | <img onerror>: ${r.injectedImgOnerror} | payload видно як текст: ${r.visibleTextHasPayload}`);
  }
})();
